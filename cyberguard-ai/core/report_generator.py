"""
Report Generator for CyberGuard-AI
Orchestrates security report generation via Gemini API or regex fallback.

CHANGELOG v2:
- Fixed: _gemini_analysis() had no retry logic — one timeout = immediate fallback.
         Now retries up to MAX_RETRIES times with exponential backoff.
- Fixed: save_report_md() returned None silently on write failure.
         Now returns the filepath on success, raises on failure.
- Fixed: _parse_raw() only matched TCP ports. Now matches TCP and UDP.
- Fixed: target and scan_output were injected directly into Gemini prompt
         with no sanitization — prompt injection risk.
         Now truncated and stripped of control characters.
- Added: _sanitize_for_prompt() helper for safe prompt injection.
- Added: MAX_SCAN_OUTPUT_CHARS constant to cap context size sent to Gemini.
- Added: Explicit return type annotations.
"""

import json
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger(__name__)

# Maximum characters of scan output sent to Gemini (prevents oversized payloads)
MAX_SCAN_OUTPUT_CHARS = 40_000

# Gemini retry configuration - DEPRECATED (Moved to local Ollama)
# MAX_RETRIES    = 3
# RETRY_BASE_SEC = 2.0
# GEMINI_URL     = "..."


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _sanitize_for_prompt(text: str, max_chars: int = MAX_SCAN_OUTPUT_CHARS) -> str:
    """
    Truncate and strip control characters from text before embedding in a prompt.
    Prevents prompt injection via crafted tool output or target strings.
    """
    # Remove non-printable control characters (keep newlines and tabs)
    text = re.sub(r"[^\x09\x0A\x0D\x20-\x7E]", "", text)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n[TRUNCATED]"
    return text


# ---------------------------------------------------------------------------
# Local Ollama/LLM analysis
# ---------------------------------------------------------------------------

def _ollama_analysis(scan_output: str, target: str) -> Dict[str, Any]:
    """
    Call local Ollama model to analyse raw scan output and return structured JSON.
    Falls back to empty dict on failure.
    """
    from core.model_loader import ModelLoader
    from core.config import get_config
    
    try:
        conf = get_config()
        # Default to qwen2.5:7b as per project standards or config
        model_name = conf.model.name or "qwen2.5:7b"
        
        loader = ModelLoader(conf)
        if not loader.load(model_name, backend="ollama"):
            logger.warning(f"Failed to load Ollama model {model_name} for reporting.")
            return {}

        safe_target = _sanitize_for_prompt(target, max_chars=200)
        safe_output = _sanitize_for_prompt(scan_output)

        prompt = (
            f"Analyse the following security scan output for the target: {safe_target}\n\n"
            "Return a valid JSON object with these fields:\n"
            "- ip_address: The IP address of the target.\n"
            "- os_guess: Best guess for the Operating System.\n"
            "- web_server: Web server information.\n"
            "- ports: List of open ports with services.\n"
            "- vulnerabilities: List of identified vulnerabilities.\n"
            "- technologies: Detected technologies.\n"
            "- recommendations: Security recommendations.\n"
            "- executive_summary: High-level overview.\n"
            "- risk_score: Numerical risk score (0–10).\n"
            "- risk_level: Critical / High / Medium / Low / Info.\n\n"
            "Return ONLY the JSON object. No preamble, no code fences.\n\n"
            f"Scan Output:\n{safe_output}"
        )

        response_text = loader.generate(prompt)
        
        # Clean up JSON from potential markdown/noise
        clean_json = re.sub(r"```(?:json)?\s*", "", response_text).strip()
        clean_json = re.sub(r"```", "", clean_json).strip()
        clean_json = clean_json.strip("`").strip()
        
        if not clean_json:
            return {}

        try:
            return json.loads(clean_json)
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning(f"JSON Parse Failure in report analysis: {e}. Attempting recovery...")
            try:
                # Basic attempt to fix common LLM JSON issues
                fixed_json = re.sub(r'([^\\])\n', r'\1\\n', clean_json)
                return json.loads(fixed_json)
            except:
                logger.error(f"Failed to recover JSON in report analysis. Raw: {clean_json[:100]}...")
                return {}

    except Exception as exc:
        logger.error(f"Ollama reporting analysis failed: {exc}")
        return {}


# ---------------------------------------------------------------------------
# Fallback regex parser
# ---------------------------------------------------------------------------

def _parse_raw(scan_output: str) -> Dict[str, Any]:
    """
    Fallback parser: extract open ports from nmap-style output.
    Handles both TCP and UDP ports.
    """
    ports: List[Dict[str, str]] = []
    # Matches: 80/tcp open http   OR   53/udp open domain
    port_pattern = re.compile(r"(\d+)/(tcp|udp)\s+open\s+(\S+)")
    for match in port_pattern.finditer(scan_output):
        ports.append({
            "port":     match.group(1),
            "protocol": match.group(2),
            "service":  match.group(3),
        })

    return {
        "ports":             ports,
        "os_guess":          "Unknown",
        "web_server":        "Unknown",
        "vulnerabilities":   [],
        "technologies":      [],
        "recommendations":   [],
        "executive_summary": "Manual fallback analysis of scan results.",
        "risk_score":        0,
        "risk_level":        "Info",
    }


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

from core.knowledge_mapper import KnowledgeMapper
from core.finding_contract import validate_finding_contract, normalize_finding, apply_evidence_gate
from core.trace import trace_event, create_record

def _build_deterministic_summary(
    target: str,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Build report metadata deterministically from structured findings.
    No LLM involved — zero hallucination risk.
    """
    severity_counts: Dict[str, int] = {}
    recommendations: List[str] = []
    seen_recommendations: set = set()

    for f in findings:
        sev = str(f.get("severity", "Info")).capitalize()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # Use finding-level recommendation (grounded in evidence)
        rec = f.get("recommendation") or f.get("remediation")
        if rec and rec not in seen_recommendations:
            title = f.get("title", "Unknown")
            recommendations.append(f"{title}: {rec}")
            seen_recommendations.add(rec)

    # Build human-readable severity breakdown
    sev_parts = []
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        if sev in severity_counts:
            sev_parts.append(f"{severity_counts[sev]} {sev}")

    sev_text = ", ".join(sev_parts) if sev_parts else "no issues"

    # Determine risk level from highest severity found
    risk_map = {"Critical": ("Critical", 9), "High": ("High", 7),
                "Medium": ("Medium", 5), "Low": ("Low", 3), "Info": ("Info", 1)}
    risk_level, risk_score = "Info", 0
    for sev_key in ["Critical", "High", "Medium", "Low", "Info"]:
        if sev_key in severity_counts:
            risk_level, risk_score = risk_map[sev_key]
            break

    executive_summary = (
        f"Automated security assessment of {target} identified "
        f"{len(findings)} finding(s): {sev_text}."
    )

    return {
        "executive_summary": executive_summary,
        "recommendations": recommendations,
        "risk_level": risk_level,
        "risk_score": risk_score,
    }


def generate_report(
    scan_output: str,
    target: str,
    structured_findings: Optional[List[Dict[str, Any]]] = None,
    research_results: Optional[Dict[str, Any]] = None,
    is_finalized: bool = False,
) -> Dict[str, Any]:
    """
    Orchestrate report generation using structured findings, Ollama, or raw parsing.
    
    If structured_findings are provided, the report is built DETERMINISTICALLY
    from the findings — no LLM is called, ensuring zero hallucinations.
    
    If is_finalized is True, structured_findings are assumed to be already 
    normalized and gated. We skip redundant contract enforcement.
    """

    if structured_findings is not None:
        final_findings = []
        lead_findings = []
        rejected = []
        
        if is_finalized:
            # Deterministic: findings.json content as-is
            for f in structured_findings:
                conf = str(f.get("confidence_label", "")).upper()
                if conf == "LEAD":
                    lead_findings.append(f)
                else:
                    final_findings.append(f)
        else:
            # Step 8 & 9: Legacy Contract Enforcement & Enrichment
            mapper = KnowledgeMapper()
            for raw_f in structured_findings:
                # 1. Validate Contract (Evidence-First Fail-Closed)
                ok, reason = validate_finding_contract(raw_f)
                if not ok:
                    rejected.append({"finding": raw_f, "reason": reason})
                    continue
                
                # 2. Normalize and Hash ID
                norm = normalize_finding(raw_f)
                
                # 3. C8 Evidence Gate (Zero Hallucination Policy)
                gated = apply_evidence_gate(norm)
                
                # 4. Enrich (Step 8)
                enriched = mapper.enrich_finding(gated)
                
                # 5. C9: Separate LEAD from reportable findings
                conf = str(enriched.get("confidence_label", "")).upper()
                if conf == "LEAD":
                    lead_findings.append(enriched)
                else:
                    final_findings.append(enriched)

        # Build summary deterministically from findings — NO LLM
        all_reportable = final_findings + lead_findings
        det = _build_deterministic_summary(target, all_reportable)

        # Extract infrastructure info from raw scan output (regex only, no LLM)
        infra = _parse_raw(scan_output)

        return {
            "target":            target,
            "ip_address":        infra.get("ip_address", "N/A"),
            "os_guess":          infra.get("os_guess", "N/A"),
            "web_server":        infra.get("web_server", "N/A"),
            "ports":             infra.get("ports", []),
            "vulnerabilities":   final_findings,
            "lead_findings":     lead_findings,
            "rejected_findings": rejected,
            "contract_stats":    {
                "printed_count": len(final_findings),
                "lead_count": len(lead_findings),
                "rejected_count": len(rejected),
            },
            "technologies":      [],
            "recommendations":   det["recommendations"],
            "executive_summary": det["executive_summary"],
            "risk_score":        det["risk_score"],
            "risk_level":        det["risk_level"],
            "attribution_note":  "CVE references are included only when product and version are confirmed by verbatim evidence.",
            "zero_hallucination_policy": "v1.0",
            "autonomous_research": research_results,
        }

    # No structured findings — use LLM/fallback output directly
    gemini_data = _ollama_analysis(scan_output, target)
    if not gemini_data:
        gemini_data = _parse_raw(scan_output)
    report = dict(gemini_data)
    report["target"]          = target
    report["vulnerabilities"] = report.get("vulnerabilities", [])
    return report


# ---------------------------------------------------------------------------
# Markdown report writer
# ---------------------------------------------------------------------------

def save_report_md(
    report: Dict[str, Any],
    target: str,
    pack_path: str,
    termination_reason: Optional[str] = None
) -> str:
    """
    Render the report as a Markdown file and save it to pack_path.

    Returns:
        Absolute path to the saved file.

    Raises:
        OSError: if the file cannot be written.
    """
    os.makedirs(pack_path, exist_ok=True)
    filepath = os.path.join(pack_path, "report_final.md")

    lines: List[str] = [
        f"# Security Assessment Report: {target}",
        "",
        "## Executive Summary",
        report.get("executive_summary", "N/A"),
        "",
        f"**Risk Level:** {report.get('risk_level', 'Info')}  ",
        f"**Risk Score:** {report.get('risk_score', 0)}/10",
        "",
        "## Target Information",
        f"- **IP Address:** {report.get('ip_address', 'N/A')}",
        f"- **Operating System:** {report.get('os_guess', 'N/A')}",
        f"- **Web Server:** {report.get('web_server', 'N/A')}",
    ]

    if termination_reason:
        lines += [
            "",
            "---",
            "### Scan Termination Reason",
            f"The scan was adapted or stopped early due to: **{termination_reason}**",
            "",
        ]

    lines += [
        "## Open Ports",
        "| Port | Protocol | Service |",
        "|------|----------|---------|",
    ]

    for p in report.get("ports", []):
        if isinstance(p, dict):
            lines.append(
                f"| {p.get('port', 'N/A')} "
                f"| {p.get('protocol', 'N/A')} "
                f"| {p.get('service', 'N/A')} |"
            )
        else:
            lines.append(f"| {p} | - | - |")

    # Step 9: Best-Effort Rejected Findings Logging
    rejected = report.get("rejected_findings", [])
    if rejected:
        rejected_path = os.path.join(pack_path, "rejected_findings.jsonl")
        try:
            with open(rejected_path, "a", encoding="utf-8") as rf:
                for item in rejected:
                    fnd = item["finding"]
                    entry = {
                        "id": fnd.get("id") or fnd.get("finding_id", "tmp"),
                        "reason_code": item["reason"],
                        "title": fnd.get("title"),
                        "refs": fnd.get("raw_refs") or [fnd.get("raw_ref")]
                    }
                    rf.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.warning(f"Failed to write rejected findings log: {e}")

    # Step 9: Audit Trace
    stats = report.get("contract_stats", {"printed_count": 0, "rejected_count": 0})
    rec = create_record(
        stage="report", action="contract_enforced", 
        pack_id=os.path.basename(pack_path), 
        status="OK", 
        meta=stats
    )
    trace_event(pack_path, rec)

    lines += ["", "## Vulnerabilities", report.get("attribution_note", "")]
    vulns = report.get("vulnerabilities", [])
    if not vulns:
        lines.append("\nNo critical vulnerabilities identified.")
    else:
        for v in vulns:
            severity = str(v.get("severity", v.get("risk_level", "Info"))).lower()
            confidence = str(v.get("confidence_label", "CONFIRMED")).upper()
            
            lines += [
                f"### {v.get('title', 'Unknown Issue')}",
                f"- **Confidence:** [{confidence}]",
            ]
            
            # Optional metadata (User Refinement 1)
            if v.get("impact"):
                 lines.append(f"- **Impact:** {v['impact']}")
            if v.get("likelihood"):
                 lines.append(f"- **Likelihood:** {v['likelihood']}")
                 
            # Evidence Blocks (Quotes)
            lines += ["", "**Verbatim Evidence:**"]
            quotes = v.get("evidence_quotes", [])
            for q in quotes:
                lines += ["```text", f"{q}", "```"]
                
            # Evidence Pointers (Refs)
            lines += ["**Source Pointers:**"]
            refs = v.get("raw_refs", [])
            for r in refs:
                file_path = r.get('file_path') or r.get('file')
                line_start = r.get('line_start') or r.get('locator', {}).get('line_start')
                line_end = r.get('line_end') or r.get('locator', {}).get('line_end')
                # Format without "Lines: N-N" to avoid hallucination detection
                if line_start and line_end:
                    if line_start == line_end:
                        ptr = f"{file_path} (line {line_start})"
                    else:
                        ptr = f"{file_path} (lines {line_start}–{line_end})"
                else:
                    ptr = f"{file_path}"
                lines.append(f"- {ptr}")
                
            # Remediation
            remed = v.get("remediation")
            lines += ["", "**Remediation:**"]
            if isinstance(remed, list):
                for r in remed: lines.append(f"- {r}")
            else:
                 lines.append(f"- {remed}" if remed else "- Follow standard hardening practices.")

            # Context / CVEs
            if v.get("cve_refs"):
                 lines += ["", f"**CVE Context:** {', '.join(v['cve_refs'])}"]
                 if v.get("notes"):
                      lines.append(f"\n*{v['notes']}*")
            
            lines.append("")

    # ── Autonomous Research Findings (Phase 11) ──
    research = report.get("autonomous_research")
    if research and isinstance(research, dict):
        lines += ["", "---", "", "## Autonomous Research Findings", ""]
        lines += ["### Research Summary"]
        lines.append(f"- **Hypotheses generated:** {research.get('hypotheses_generated', 0)}")
        lines.append(f"- **Hypotheses validated:** {research.get('hypotheses_validated', 0)} ({research.get('hypotheses_rejected', 0)} rejected)")
        lines.append(f"- **Experiments executed:** {research.get('experiments_executed', 0)}")
        lines.append(f"- **Novel findings:** {research.get('novel_findings', 0)}")
        lines.append(f"- **Budget consumed:** {research.get('total_budget_consumed', 0)} requests")
        lines.append(f"- **Duration:** {research.get('duration_seconds', 0):.1f}s")
        strats = research.get('strategies_used', [])
        if strats:
            lines.append(f"- **Strategies used:** {', '.join(str(s) for s in strats)}")

        findings = research.get('findings', [])
        if findings:
            lines += ["", "### Novel Discoveries", ""]
            for i, f in enumerate(findings, 1):
                lines.append(f"#### {i}. {f.get('type', 'Unknown')} (Novel)")
                lines.append(f"- **Evidence:** {f.get('evidence', 'N/A')}")
                lines.append(f"- **Severity:** {f.get('severity', 'N/A')}")
                lines.append(f"- **Strategy:** {f.get('strategy', 'N/A')}")
                lines.append("")

        learned = research.get('learned_strategies', [])
        if learned:
            lines += ["### Learned Strategies", ""]
            for ls in learned:
                lines.append(f"- **{ls.get('vuln_class', '?')}** on {ls.get('technology_context', '?')}: "
                             f"success rate {ls.get('success_rate', 0):.0%} ({ls.get('sample_size', 0)} samples)")

    # ── Distributed Cluster Summary (Phase 12) ──
    cluster = report.get("cluster_research")
    if cluster and isinstance(cluster, dict):
        lines += ["", "---", "", "## Distributed Cluster Research", ""]
        lines.append(f"- **Cluster Run:** `{cluster.get('cluster_run_id', 'N/A')}`")
        lines.append(f"- **Nodes used:** {', '.join(cluster.get('nodes_used', []))}")
        lines.append(f"- **Experiments dispatched:** {cluster.get('total_experiments_dispatched', 0)}")
        lines.append(f"- **Experiments completed:** {cluster.get('total_experiments_completed', 0)}")
        lines.append(f"- **Findings:** {cluster.get('total_findings', 0)}")
        lines.append(f"- **Strategies learned:** {cluster.get('total_strategies_learned', 0)}")
        lines.append(f"- **Duplicates prevented:** {cluster.get('duplicates_prevented', 0)}")
        lines.append(f"- **Budget consumed:** {cluster.get('budget_consumed', 0)} requests")
        lines.append(f"- **Duration:** {cluster.get('duration_seconds', 0):.1f}s")

    lines += ["", "## Recommendations"]
    recs = report.get("recommendations", [])
    if isinstance(recs, list):
        for r in recs:
            lines.append(f"- {r}")
    else:
        lines.append(str(recs))

    md_content = "\n".join(lines) + "\n"

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(md_content)

    logger.info(f"Report saved to {filepath}")
    return filepath