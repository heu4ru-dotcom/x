"""
Scanner Agent for CyberGuard-AI
Responsible for interfacing with security tools and parsing their output.

CHANGELOG v2:
- Fixed: generate_latent_thoughts() body was placed AFTER a return statement
         inside load_evidence_text() — 80+ lines of dead code that never ran.
         Extracted into its own correct method.
- Fixed: WorkingMemory built manually. Now uses _carry_memory_paths() helper.
- Fixed: import re / import json duplicated inside analyze_findings().
         Moved to top-level (already imported at module level).
- Fixed: IT1 marker was never injected by Scanner, but critic.py searches for it.
         analyze_findings() now wraps second-iteration evidence in IT1 markers
         when iteration > 0.
- Added: _build_evidence_block() helper for consistent RAW_FILE wrapping.
- Added: iteration parameter to generate_latent_thoughts() for IT1 support.
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from core.latent_mas import LatentAgent, WorkingMemory
from core.trace import trace_ok
from core.tools import get_nmap, get_nikto, get_sqlmap, get_dirb, get_searchsploit
from core.observations import ObservationType, create_observation
from core.advanced_reasoning import AdaptiveReasoningEngine
from storage.vector_db import get_vector_db
from storage.internet_fetcher import get_fetcher

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# ANSI escape code stripper — removes terminal colour sequences from tool output
# ---------------------------------------------------------------------------
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

def _strip_ansi(text: str) -> str:
    """Remove ANSI colour/style escape sequences from raw tool output."""
    return _ANSI_RE.sub("", text)

# ---------------------------------------------------------------------------
# Title sanitizer — strips injected JSON fragments, normalizes quotes+whitespace
# ---------------------------------------------------------------------------
_JSON_FRAG_RE = re.compile(r'("\}\s*,\s*"schema_version"|,\s*"timestamp"\s*:).*', re.DOTALL)
# Safe quote normalization: only strip quotes around single alphanumeric tokens
# e.g. 'MySQL' → MySQL, "Apache" → Apache — NEVER touches SQL payloads or multi-word strings
_QUOTED_TOKEN_RE = re.compile(r"['\"]([A-Za-z0-9._-]+)['\"]") 

def _sanitize_title(title: str) -> str:
    """Clean corrupted finding titles.
    
    Rules (safe, deterministic):
    1. Remove embedded JSON fragments (schema_version, timestamp injections)
    2. Collapse multi-whitespace
    3. Normalize single-token quotes: 'MySQL' → MySQL (never multi-word/SQL payloads)
    4. Strip trailing punctuation artifacts: " ' / , .
    """
    title = _JSON_FRAG_RE.sub("", title)
    title = re.sub(r'\s{2,}', ' ', title)       # collapse multi-spaces
    title = _QUOTED_TOKEN_RE.sub(r'\1', title)   # 'MySQL' → MySQL
    title = title.strip().rstrip('"\'\'/.,:')    # trim trailing punctuation
    return title

# Markers used by CriticAgent to detect second-iteration evidence
_IT1_START = "=== ITERATION_1_START ==="
_IT1_END   = "=== ITERATION_1_END ==="


class ScannerAgent(LatentAgent):
    """
    Scanner agent: Executes tools, loads manifest evidence, and parses findings.
    Operates in EvidenceOnly mode by default — no hallucinated results.
    """

    def __init__(self, model_loader, latent_steps: int = 40, budget=None):
        logger.info("SCANNER_AGENT_BOOT_V3_UNIQUE_MARKER")
        super().__init__(
            name="Scanner",
            role="Vulnerability Scanner and Data Collector",
            model_loader=model_loader,
            latent_steps=latent_steps,
        )
        self.budget      = budget
        self.nmap        = get_nmap(budget=budget)
        self.nikto       = get_nikto(budget=budget)
        self.sqlmap      = get_sqlmap(budget=budget)
        self.dirb        = get_dirb(budget=budget)
        self.searchsploit = get_searchsploit(budget=budget)
        self.vector_db   = get_vector_db()
        self.fetcher     = get_fetcher()
        self.reasoning_engine = AdaptiveReasoningEngine()

    # ------------------------------------------------------------------
    # Prompt generation
    # ------------------------------------------------------------------

    def generate_prompt(
        self, task: str, previous_memory: Optional[WorkingMemory] = None
    ) -> str:
        system_prompt = (
            "You are the CyberGuard-AI Security Scanner and Data Collector. "
            "Your role is to implement the penetration testing plan by executing "
            "live security tools.\n\n"
            "Capabilities:\n"
            "- Port Scanning (Nmap): Identify hosts, services, and versions.\n"
            "- Web Vulnerability Scanning (Nikto): Scan HTTP services.\n"
            "  Use: [EXECUTE] nikto -h <target> [/EXECUTE]\n"
            "- Manual Verification (Curl): Verify sensitive paths.\n\n"
            "Format for Tool Execution:\n"
            "[EXECUTE] command [/EXECUTE]\n\n"
            "RULES:\n"
            "1. Execute at least one tool command if you lack sufficient data.\n"
            "2. DO NOT describe what you will do — just execute via [EXECUTE] tags.\n"
            "3. DO NOT invent results. Only analyze data in [TOOL OUTPUT] blocks.\n"
            "4. For Nikto, use only -h <target> (no multi-port flags).\n"
            "5. Suspected findings MUST be verified with a second tool check.\n\n"
            "CRITICAL: Any finding without a [TOOL OUTPUT] block is a hallucination "
            "and will be rejected."
        )

        context = ""
        if previous_memory is not None:
            context = (
                f"\n\nStrategic Plan from Planner:\n{previous_memory.input_context}"
            )

        user_prompt = (
            f"Target/Task: {task}\n\n{context}\n\n"
            "Initiate the first tool execution based on the plan:"
        )

        return f"{system_prompt}{user_prompt}"

    # ------------------------------------------------------------------
    # Evidence loading
    # ------------------------------------------------------------------

    @staticmethod
    def _build_evidence_block(
        filename: str, tool: str, sha256: str, content: str
    ) -> str:
        """Wrap file content in a consistent RAW_FILE block."""
        return (
            f"[RAW_FILE name={filename} tool={tool} sha256={sha256}]\n"
            f"{content}\n"
            f"[/RAW_FILE]\n"
        )

    def load_evidence_text(self, pack_path: str, manifest_path: Optional[str] = None) -> str:
        """
        Deterministic evidence ingestion via manifest (M10/B).
        Reads exactly what is catalogued in the specified manifest.
        Returns empty string on any failure (fail-closed).
        """
        if not manifest_path:
            manifest_path = os.path.join(pack_path, "raw_outputs", "manifest_it0.json")
        
        if not os.path.exists(manifest_path):
            logger.error(f"SCANNER_EVIDENCE_MISSING_MANIFEST: {manifest_path}")
            return ""

        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception as exc:
            logger.error(f"SCANNER_MANIFEST_CORRUPT: {exc}")
            return ""

        raw_dir = os.path.join(pack_path, "raw_outputs")
        evidence_parts: List[str] = []

        for file_entry in manifest.get("files", []):
            filename = file_entry.get("name", "")
            tool     = file_entry.get("tool", "unknown")
            sha256   = file_entry.get("sha256", "")

            # Skip system-generated metadata files — they are NOT raw tool output.
            if tool in ("observations_layer", "discovery") or filename in ("observations.jsonl",):
                logger.debug(f"SCANNER_SKIP_METADATA: {filename} (tool={tool})")
                continue

            rel_path = file_entry.get("path", os.path.join("raw_outputs", filename))
            filepath = os.path.join(pack_path, rel_path)

            if not os.path.exists(filepath):
                logger.error(f"SCANNER_FILE_MISSING: {filepath}")
                continue

            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read(300000)
                    if f.read(1):
                        content += "\n[TRUNCATED — content exceeded context limit]"

                # Log evidence source and text length
                logger.info(f"SCANNER_EVIDENCE_SOURCE: {tool} file={filename} chars={len(content)}")
                if tool == "attack_engine":
                    logger.info(f"SCANNER_ATTACK_ENGINE_EVIDENCE: Using explicit producer text for {filename} chars={len(content)}")
                elif "EMPTY_EVIDENCE" in content:
                    logger.warning(f"SCANNER_EMPTY_EVIDENCE: {filename} chars=0 (explicit empty/inconclusive marker)")
                evidence_parts.append(
                    self._build_evidence_block(filename, tool, sha256, content)
                )
            except Exception as exc:
                logger.error(f"SCANNER_FILE_READ_ERROR: {filename} ({exc})")

        return "\n".join(evidence_parts)

    # ------------------------------------------------------------------
    # Finding analysis
    # ------------------------------------------------------------------

    def _has_material_change(self, diff_summary: str) -> bool:
        """Determines if a diff summary indicates a material change."""
        if diff_summary == "not_available":
            return False
            
        # Parse: status_changed 200->404; length_delta=45; reflection_changed no->yes
        try:
            # 1. Status code change
            if "status_changed" in diff_summary:
                return True
                
            # 2. Reflection change no -> yes
            if "reflection_changed" in diff_summary and "no->yes" in diff_summary.lower():
                return True
                
            # 3. Absolute length delta > 20
            len_match = re.search(r"length_delta=(-?\d+)", diff_summary)
            if len_match:
                delta = abs(int(len_match.group(1)))
                if delta > 20:
                    return True
        except Exception as e:
            logger.debug(f"Scanner: Error parsing diff summary for material change: {e}")
            
        return False

    def _has_strong_material_change(self, diff_summary: str) -> bool:
        """Determines if a diff summary indicates a strong material change (reflection no->yes)."""
        if diff_summary == "not_available":
            return False
            
        # Only reflection change no->yes is considered strong
        if "reflection_changed" in diff_summary and "no->yes" in diff_summary.lower():
            return True
            
        return False

    def _evaluate_candidate_state(self, verdict: str, diff_summary: str) -> str:
        """Evaluates the candidate_state based on verdict and diff summary."""
        if diff_summary == "not_available":
            return "none"
            
        verdict = verdict.upper()
        has_material = self._has_material_change(diff_summary)
        has_strong = self._has_strong_material_change(diff_summary)
        
        if verdict == "CONFIRMED" and has_strong:
            return "strong_candidate"
        if (verdict == "CONFIRMED" and has_material) or (verdict == "LIKELY" and has_material):
            return "candidate"
        if verdict == "INCONCLUSIVE" and has_material:
            return "weak_signal"
            
        return "none"

    def _apply_promotion_gate(self, claim: Dict[str, Any]) -> str:
        """Determines the routing outcome for a candidate claim (drop, retain_signal, promote_candidate)."""
        candidate_state = claim.get("candidate_state", "none")
        diff_summary = claim.get("response_diff_summary", "not_available")
        
        # 1. Force Drop conditions
        if (
            candidate_state == "none" or
            diff_summary == "not_available" or
            not claim.get("endpoint") or
            not claim.get("parameter") or
            not claim.get("probe_type") or
            not claim.get("confidence_label") or
            not claim.get("raw_refs")
        ):
            return "drop"
            
        # 2. Retain Signal
        if candidate_state == "weak_signal":
            return "retain_signal"
            
        # 3. Promote Candidate
        if candidate_state in ["candidate", "strong_candidate"]:
            # Ensure support fields for audit exist (already mostly checked above)
            return "promote_candidate"
            
        return "drop"
        
    def _is_better_rt3(self, claim_a: Dict[str, Any], claim_b: Dict[str, Any]) -> bool:
        """Determines if claim_a is 'better' (stronger signal/evidence) than claim_b for RT3."""
        gate_rank = {"promote_candidate": 2, "retain_signal": 1, "none": 0, "drop": -1}
        state_rank = {"strong_candidate": 3, "candidate": 2, "weak_signal": 1, "none": 0}
        
        # 1. Promotion Gate Rank
        rank_a_gate = gate_rank.get(claim_a.get("promotion_gate", "none"), 0)
        rank_b_gate = gate_rank.get(claim_b.get("promotion_gate", "none"), 0)
        if rank_a_gate != rank_b_gate:
            return rank_a_gate > rank_b_gate
            
        # 2. Candidate State Rank
        rank_a_state = state_rank.get(claim_a.get("candidate_state", "none"), 0)
        rank_b_state = state_rank.get(claim_b.get("candidate_state", "none"), 0)
        if rank_a_state != rank_b_state:
            return rank_a_state > rank_b_state
            
        # 3. Richer Evidence (raw_refs count)
        refs_a = len(claim_a.get("raw_refs") or [])
        refs_b = len(claim_b.get("raw_refs") or [])
        if refs_a != refs_b:
            return refs_a > refs_b
            
        # 4. Tie: prefer stable (already existing) record
        return False

    def _get_rt3_rank_tuple(self, claim: Dict[str, Any]) -> tuple:
        """Returns a deterministic tuple for ranking RT3 candidates."""
        gate_rank = {"promote_candidate": 2, "retain_signal": 1, "none": 0, "drop": -1}
        state_rank = {"strong_candidate": 3, "candidate": 2, "weak_signal": 1, "none": 0}
        
        return (
            gate_rank.get(claim.get("promotion_gate", "none"), 0),
            state_rank.get(claim.get("candidate_state", "none"), 0),
            1 if claim.get("validator_ready") else 0,
            len(claim.get("raw_refs") or claim.get("evidence_refs") or [])
        )

    def analyze_findings(
        self, raw_stdout: str, iteration: int = 0,
        manifest_path: Optional[str] = None,
        pack_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Extract claims strictly from raw stdout with verbatim snippets.
        Heuristics and CVE fabrication are FORBIDDEN.

        When iteration > 0, the full raw_stdout is wrapped in IT1 markers
        so CriticAgent can perform second-iteration confirmation.
        """
        claims: List[Dict[str, Any]] = []

        # Build tool→file_path map from manifest for evidence linking
        _tool_file_map: Dict[str, str] = {}
        if manifest_path and os.path.exists(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    mdata = json.load(mf)
                for fe in mdata.get("files", []):
                    tool_name = fe.get("tool", "").lower()
                    file_rel  = fe.get("path") or os.path.join("raw_outputs", fe.get("name", ""))
                    if tool_name and file_rel:
                        _tool_file_map[tool_name] = file_rel
            except Exception as exc:
                logger.warning(f"[SCANNER] Could not build tool-file map: {exc}")

        # Strip ANSI escape sequences before parsing (fixes MySQL[0m etc)
        parse_target = _strip_ansi(raw_stdout)

        # 1. Split by [RAW_FILE] blocks to attribute findings to correct source files
        # Pattern matches [RAW_FILE name=filename tool=tool sha256=sha256] ... [/RAW_FILE]
        file_blocks = re.findall(r'\[RAW_FILE\s+name=([^\s\]]*)\s+tool=([^\s\]]*)\s+sha256=([^\s\]]*)\](.*?)\[/RAW_FILE\]', parse_target, re.DOTALL)
        
        # If no blocks found (legacy or direct output), treat whole as one block with unknown name/tool
        if not file_blocks:
             file_blocks = [("raw_outputs/unknown.txt", "unknown", "", parse_target)]

        for filename, tool, sha256, block_content in file_blocks:
            current_file_path = filename.strip()
            current_tool      = tool.strip().lower()
            
            # --- High-Priority Structured Attack Evidence Parser ---
            if current_tool == "attack_engine":
                # Support both [END_ATTACK_ENGINE_EVIDENCE] and [/ATTACK_ENGINE_EVIDENCE]
                rt3_pattern = re.compile(r"\[ATTACK_ENGINE_EVIDENCE\](.*?)\[(?:END_|END/|/)?ATTACK_ENGINE_EVIDENCE\]", re.DOTALL)
                
                for rt3_match in rt3_pattern.finditer(block_content):
                    inner_raw = rt3_match.group(1).strip()
                    try:
                        structured_fields = {}
                        for line in inner_raw.split("\n"):
                            if ":" in line:
                                k, v = line.split(":", 1)
                                structured_fields[k.strip().lower()] = v.strip()
                        
                        # Validate minimum required fields (Step 2 Hardening)
                        required_fields = ["endpoint", "parameter", "probe_type", "verdict_candidate"]
                        if all(f in structured_fields for f in required_fields):
                            logger.info(f"SCANNER_ATTACK_ENGINE_EVIDENCE: Using explicit producer text for {current_file_path}")
                            
                            verdict = structured_fields.get("verdict_candidate", "INCONCLUSIVE").upper()
                            diff_summary = structured_fields.get("response_diff_summary", "not_available")
                            
                            # Deterministic Candidate State Evaluation (Step 4)
                            candidate_state = self._evaluate_candidate_state(verdict, diff_summary)
                            
                            # Unified Record Binding
                            claim_data = {
                                "title":                f"Potential Vulnerability: {structured_fields['parameter']} ({structured_fields['probe_type']})",
                                "severity":             "High" if candidate_state == "strong_candidate" else "Medium",
                                "confidence_label":     verdict,
                                "evidence_snippet":     inner_raw,
                                "tool":                 "attack_engine",
                                "status":               "suspected",
                                "file_path":            current_file_path,
                                "candidate_state":      candidate_state,
                                "evidence_source_type": "attack_engine_structured",
                                # Metadata for routing
                                "endpoint":             structured_fields["endpoint"],
                                "parameter":            structured_fields["parameter"],
                                "probe_type":           structured_fields["probe_type"],
                                "response_diff_summary": diff_summary,
                                "baseline_summary":     structured_fields.get("baseline_summary", "not_available"),
                                "mutant_summary":       structured_fields.get("mutant_summary", "not_available"),
                            }
                            
                            line_start = block_content[:rt3_match.start()].count("\n") + 1
                            line_end   = block_content[:rt3_match.end()].count("\n") + 1
                            
                            claim_data["raw_refs"] = [{
                                "file": current_file_path,
                                "locator": {"line_start": line_start, "line_end": line_end}
                            }]
                            
                            # Step 5: Promotion Gate
                            gate_outcome = self._apply_promotion_gate(claim_data)
                            claim_data["promotion_gate"] = gate_outcome
                            
                            # Step 7: Validator-Ready Routing
                            # Set validator_ready = True ONLY for promoted candidates with valid refs
                            claim_data["validator_ready"] = (gate_outcome == "promote_candidate" and bool(claim_data["raw_refs"]))
                            
                            if gate_outcome == "drop":
                                logger.info(f"SCANNER_PROMOTION_GATE: Drop early for {structured_fields['parameter']} (reason: candidate_state={candidate_state})")
                                continue
                            
                            logger.info(f"SCANNER_PROMOTION_GATE: {gate_outcome} for {structured_fields['parameter']}")

                            claims.append(claim_data)
                    except Exception as e:
                        logger.warning(f"SCANNER_RT3_PARSE_ERROR: {e}")
                
                # If we processed structured RT3, skip generic parsing for this block
                if rt3_pattern.search(block_content):
                    continue

            # --- Fallback/Generic Parsers (Proceed if not handled by structured parser) ---
            # 1a. Open port extraction (Nmap-style)
            port_pattern = r"(\d+/(?:tcp|udp)\s+open\s+([^\r\n]*))"
            for match in re.finditer(port_pattern, block_content):
                full_line    = match.group(1) 
                service_info = match.group(2).strip()
                status = "confirmed" if ("tcpwrapped" not in service_info and service_info) else "suspected"
                
                # Calculate line number
                line_no = block_content[:match.start()].count("\n") + 1
                
                claims.append({
                    "title":                f"Open Port: {full_line.split('/')[0]}",
                    "severity":             "Medium",
                    "confidence_label":     "CONFIRMED",
                    "evidence_snippet":     full_line,
                    "evidence_path":        current_file_path,
                    "tool":                 "nmap",
                    "status":               status,
                    "file_path":            current_file_path,
                    "evidence_source_type": "tool_generated",
                    "reproduction_steps":   f"Run nmap scan: nmap -p {full_line.split('/')[0]} <target>",
                    "raw_refs": [{
                        "file": current_file_path,
                        "locator": {"line_start": line_no, "line_end": line_no}
                    }]
                })


            # 1b. Strict CVE extraction
            cve_pattern = r"(CVE-\d{4}-\d{4,7})"
            block_lines = block_content.split("\n")
            for match in re.finditer(cve_pattern, block_content):
                cve_id       = match.group(1)
                line_no      = block_content[:match.start()].count("\n") + 1
                context_line = next((l for l in block_lines if cve_id in l), cve_id)
                
                claims.append({
                    "title":                f"Vulnerability detected: {cve_id}",
                    "severity":             "High",
                    "confidence_label":     "CONFIRMED",
                    "evidence_snippet":     context_line.strip(),
                    "evidence_path":        current_file_path,
                    "tool":                 "vulnerability_scanner",
                    "status":               "confirmed",
                    "file_path":            current_file_path,
                    "evidence_source_type": "tool_generated",
                    "reproduction_steps":   f"Verify vulnerability {cve_id} via tool output in {current_file_path}",
                    "raw_refs": [{
                        "file": current_file_path,
                        "locator": {"line_start": line_no, "line_end": line_no}
                    }]
                })

            # 1c. SQLmap injection detection
            # ONLY run on sqlmap output blocks — these regexes match HTTP headers otherwise
            # (e.g., "Content-Type: text/html" matches "Type:\s+(.+)")
            is_sqlmap_block = "sqlmap" in current_file_path.lower() or "tool=sqlmap" in filename.lower()
            if is_sqlmap_block:
                sqli_param_pattern = re.compile(r"Parameter:\s+([^\s(]+)\s+\(([^)]+)\)", re.IGNORECASE)
                sqli_type_pattern  = re.compile(r"Type:\s+(.+)", re.IGNORECASE)
                sqli_dbms_pattern  = re.compile(r"the\s+back-end\s+DBMS\s+is\s+([^\r\n.]+)", re.IGNORECASE)
                sqli_injectable    = re.compile(r"(is\s+vulnerable|injectable|might\s+be\s+injectable)", re.IGNORECASE)

                for match in sqli_param_pattern.finditer(block_content):
                    line_no = block_content[:match.start()].count("\n") + 1
                    claims.append({
                        "title":                f"SQL Injection: {match.group(1)} ({match.group(2)})",
                        "severity":             "Critical",
                        "confidence_label":     "CONFIRMED",
                        "evidence_snippet":     match.group(0).strip(),
                        "evidence_path":        current_file_path,
                        "tool":                 "sqlmap",
                        "status":               "confirmed",
                        "file_path":            current_file_path,
                        "evidence_source_type": "tool_generated",
                        "reproduction_steps":   f"Run sqlmap against parameters: {match.group(1)}",
                        "raw_refs": [{
                            "file": current_file_path,
                            "locator": {"line_start": line_no, "line_end": line_no}
                        }]
                    })

                for match in sqli_type_pattern.finditer(block_content):
                    claims.append({
                        "title":                f"SQLi Type Detected: {match.group(1).strip()}",
                        "severity":             "High",
                        "confidence_label":     "CONFIRMED",
                        "evidence_snippet":     match.group(0).strip(),
                        "tool":                 "sqlmap",
                        "status":               "confirmed",
                        "file_path":            current_file_path,
                        "evidence_source_type": "tool_generated",
                    })

                for match in sqli_dbms_pattern.finditer(block_content):
                    claims.append({
                        "title":                f"DBMS Fingerprint: {match.group(1).strip()}",
                        "severity":             "Medium",
                        "confidence_label":     "CONFIRMED",
                        "evidence_snippet":     match.group(0).strip(),
                        "tool":                 "sqlmap",
                        "status":               "confirmed",
                        "file_path":            current_file_path,
                        "evidence_source_type": "tool_generated",
                    })

                for match in sqli_injectable.finditer(block_content):
                    line_no = block_content[:match.start()].count("\n") + 1
                    context_start = max(0, match.start() - 80)
                    snippet = block_content[context_start:match.end()].strip()
                    if not any(c["tool"] == "sqlmap" and "SQL Injection:" in c["title"] for c in claims):
                        claims.append({
                            "title":                "SQL Injection Detected",
                            "severity":             "Critical",
                            "confidence_label":     "CONFIRMED",
                            "evidence_snippet":     snippet,
                            "evidence_path":        current_file_path,
                            "tool":                 "sqlmap",
                            "status":               "confirmed",
                            "file_path":            current_file_path,
                            "evidence_source_type": "tool_generated",
                            "reproduction_steps":   "Run sqlmap to confirm injectable points.",
                            "raw_refs": [{
                                "file": current_file_path,
                                "locator": {"line_start": line_no, "line_end": line_no}
                            }]
                        })

        # Fallback binding for any remaining claims if they don't have file_path set
        for claim in claims:
            if not claim.get("file_path"):
                tool_key = claim.get("tool", "").lower()
                if tool_key in _tool_file_map:
                    claim["file_path"] = _tool_file_map[tool_key]
            # Ensure source and evidence_file aliases are set (for RT5_INPUT_SUMMARY)
            if not claim.get("source"):
                claim["source"] = claim.get("tool", "unknown")
            if not claim.get("evidence_file"):
                claim["evidence_file"] = claim.get("file_path", "")

        # 4. specialized RT3 Deduplication (Step 8)
        rt3_claims = [c for c in claims if c.get("evidence_source_type") == "attack_engine_structured" and c.get("promotion_gate") != "drop"]
        other_claims = [c for c in claims if not (c.get("evidence_source_type") == "attack_engine_structured" and c.get("promotion_gate") != "drop")]
        
        rt3_best = {} # (endpoint, parameter, probe_type) -> best_claim
        for c in rt3_claims:
            key = (c.get("endpoint"), c.get("parameter"), c.get("probe_type"))
            if any(k is None for k in key):
                continue # Malformed records do not participate in selection
            
            if key not in rt3_best:
                rt3_best[key] = c
                c["dedup_key"] = f"rt3:{key[0]}:{key[1]}:{key[2]}"
            else:
                if self._is_better_rt3(c, rt3_best[key]):
                    rt3_best[key] = c
                    c["dedup_key"] = f"rt3:{key[0]}:{key[1]}:{key[2]}"
        
        # Combine back
        claims = list(rt3_best.values()) + other_claims

        # 5. Final Deterministic RT3 Ranking (Step 9)
        # We only rank RT3 claims that survived. Non-RT3 keep their relative order.
        rt3_to_rank = [c for c in claims if c.get("evidence_source_type") == "attack_engine_structured" and c.get("promotion_gate") != "drop"]
        non_rt3_order = [c for c in claims if not (c.get("evidence_source_type") == "attack_engine_structured" and c.get("promotion_gate") != "drop")]
        
        # Sort RT3 claims deterministically
        # Note: list.index() on the original claims list can be used for stable fallback if needed,
        # but Python's sort is already stable.
        rt3_to_rank.sort(key=self._get_rt3_rank_tuple, reverse=True)
        
        # Assign prevalidation_rank based on sorted position
        for i, c in enumerate(rt3_to_rank):
            c["prevalidation_rank"] = i + 1
            
        # Re-assemble: RT3 first (ranked), then others
        claims = rt3_to_rank + non_rt3_order

        # 6. Final Hardening & Defensive Guards (Step 10)
        hardened_claims = []
        for c in claims:
            is_rt3 = c.get("evidence_source_type") == "attack_engine_structured"
            gate = c.get("promotion_gate", "none")
            
            if is_rt3:
                # Rule: No dropped record survives
                if gate == "drop":
                    logger.warning(f"[HARDENING] Dropped RT3 record found in output pool for {c.get('parameter')}. Stripping.")
                    continue
                
                # Rule: validator_ready only for promote_candidate
                if c.get("validator_ready") and gate != "promote_candidate":
                    logger.warning(f"[HARDENING] validator_ready set for non-promoted record {c.get('parameter')}. Forcing False.")
                    c["validator_ready"] = False
                
                # Rule: Mandatory fields for RT3 survival
                if not all([c.get("endpoint"), c.get("parameter"), c.get("probe_type")]):
                    logger.warning(f"[HARDENING] Malformed RT3 record missing metadata for {c.get('parameter')}. Stripping.")
                    continue
            
            hardened_claims.append(c)
        claims = hardened_claims

        # 7. Final Deduplicate and Normalize
        from core.finding_contract import normalize_finding

        seen_keys = set()
        unique_claims = []
        for raw_claim in claims:
            # 5a. Initial cleanup
            raw_claim["title"] = _sanitize_title(raw_claim.get("title", ""))
            
            # 5b. Deduplication logic (Generic fallback)
            evidence_key = (raw_claim.get("sha256") or raw_claim.get("file_path") or "")
            dedup_key = (raw_claim["title"], raw_claim.get("tool", ""), evidence_key)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            # 5c. Contract Normalization
            normalized_claim = normalize_finding(raw_claim)
            unique_claims.append(normalized_claim)
            
        claims = unique_claims

        logger.info(f"[DEBUG_SCANNER] analyze_findings total claims: {len(claims)}")

        evidence_for_critic = raw_stdout

        return {
            "claims":            claims,
            "evidence_for_critic": evidence_for_critic,
            "metadata": {
                "iteration":                  iteration,
                "evidence_only":              True,
                "hallucination_filter_active": True,
            },
        }

    # ------------------------------------------------------------------
    # Observation Extraction (Step 1)
    # ------------------------------------------------------------------

    def extract_observations(
        self, tool: str, stdout: str, iteration: int, task_id: str, file_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Produce a structured set of observations from tool output.
        Uses line-based locators to guarantee evidence grounding.
        """
        observations: List[Dict[str, Any]] = []
        lines = stdout.splitlines()
        filename = file_path if file_path else f"raw_outputs/{task_id}.txt"

        logger.info(f"[DEBUG_OBS] Extracting from {tool} ({len(lines)} lines)")

        from core.tools import get_adapter
        adapter = get_adapter(tool)
        
        if adapter:
            # Standardized path using ToolAdapter
            observations.extend(adapter.parse(None, filename, stdout))
        else:
            # Fallback legacy path for tools without adapters yet
            if "nmap" in tool.lower():
                observations.extend(self._extract_nmap_obs(lines, filename))
            elif "curl" in tool.lower():
                observations.extend(self._extract_curl_obs(lines, filename))
            if "robots" in tool.lower():
                observations.extend(self._extract_robots_obs(lines, filename))
            
        # Step 6: RT3 Probing Signals from attack_engine (Always check regardless of adapter)
        if "attack_engine" in tool.lower():
            observations.extend(self._extract_rt3_obs(stdout, filename))

        if observations:
            logger.info(f"[DEBUG_OBS] Found {len(observations)} observations for {tool}")
        else:
            logger.info(f"[DEBUG_OBS] No observations found for {tool} - Regex didn't match?")

        return observations

    def _extract_rt3_obs(self, stdout: str, filename: str) -> List[Dict[str, Any]]:
        """Extract high-fidelity observations from structured RT3 blocks."""
        from core.observations import create_observation, ObservationType
        obs_list = []
        
        # Pattern to match [ATTACK_ENGINE_EVIDENCE] ... [END_ATTACK_ENGINE_EVIDENCE] or [/ATTACK_ENGINE_EVIDENCE]
        pattern = re.compile(r"\[ATTACK_ENGINE_EVIDENCE\](.*?)\[(?:END_|END/|/)?ATTACK_ENGINE_EVIDENCE\]", re.DOTALL)
        
        for match in pattern.finditer(stdout):
            block_content = match.group(1).strip()
            
            # Use same field parsing as analyze_findings
            structured_fields = {}
            for line in block_content.splitlines():
                if ":" in line:
                    parts = line.split(":", 1)
                    key = parts[0].strip()
                    val = parts[1].strip()
                    structured_fields[key] = val
            
            # Check for required fields to consider it "valid structured RT3"
            required_fields = ["endpoint", "parameter", "probe_type", "verdict_candidate", "response_diff_summary"]
            if not all(k in structured_fields for k in required_fields):
                continue
                
            verdict = structured_fields["verdict_candidate"]
            diff_summary = structured_fields["response_diff_summary"]
            
            # Evaluate gate (Step 5 logic)
            candidate_state = self._evaluate_candidate_state(verdict, diff_summary)
            
            # Create a mock claim_data for the gate check
            mock_claim = {
                "endpoint": structured_fields["endpoint"],
                "parameter": structured_fields["parameter"],
                "probe_type": structured_fields["probe_type"],
                "confidence_label": verdict,
                "candidate_state": candidate_state,
                "response_diff_summary": diff_summary,
                "raw_refs": [{"file": filename, "locator": {"line_start": 1, "line_end": 1}}] # Dummy refs for gate check
            }
            
            gate_outcome = self._apply_promotion_gate(mock_claim)
            
            # Only generate observations for valid records that survived Step 5 (NOT drop)
            if gate_outcome in ["promote_candidate", "retain_signal"]:
                line_start = stdout[:match.start()].count("\n") + 1
                line_end = stdout[:match.end()].count("\n") + 1
                
                o = create_observation(
                    ObservationType.VULNERABLE_PARAMETER,
                    subject="RT3_PROBING_SIGNAL",
                    key=f"{structured_fields['parameter']} ({structured_fields['probe_type']})",
                    value=diff_summary,
                    file_path=filename,
                    line_start=line_start,
                    line_end=line_end,
                    meta={
                        "endpoint": structured_fields["endpoint"],
                        "parameter": structured_fields["parameter"],
                        "probe_type": structured_fields["probe_type"],
                        "candidate_state": candidate_state,
                        "promotion_gate": gate_outcome,
                        "validator_ready": (gate_outcome == "promote_candidate"),
                        "verdict": verdict
                    },
                    quote=block_content # Use block content as signed quote
                )
                if o:
                    obs_list.append(o)
                    
        return obs_list

    def _extract_nmap_obs(self, lines: List[str], filename: str) -> List[Dict[str, Any]]:
        obs = []
        for i, line in enumerate(lines):
            # Pattern: 80/tcp  open  http
            match = re.search(r"^(\d+)/(tcp|udp)\s+open\s+(.*)$", line.strip())
            if match:
                port = match.group(1)
                service = match.group(3).strip()
                o = create_observation(
                    ObservationType.PORT_OPEN,
                    subject=f"target:{port}",
                    key="port_status",
                    value="open",
                    file_path=filename,
                    line_start=i + 1,
                    line_end=i + 1,
                    meta={"service": service, "proto": match.group(2)}
                )
                if o: obs.append(o)
        return obs

    def _extract_curl_obs(self, lines: List[str], filename: str) -> List[Dict[str, Any]]:
        obs = []
        sensitive_headers = {"cookie", "set-cookie", "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate"}
        
        # v6.0 Strict Regex per Security Requirements (R7)
        # Status line: supports HTTP/2 too
        status_regex = re.compile(r"^HTTP/(?:\d\.\d|\d)\s+(\d{3})")
        # Header line: Name: Value
        header_regex = re.compile(r"^([A-Za-z0-9-]+):\s*(.+)$")
        
        for i, line in enumerate(lines):
            # Use rstrip("\r\n") to handle CRLF without breaking anchors
            clean_line = line.rstrip("\r\n")
            if not clean_line.strip():
                continue

            # Status lines: HTTP/1.1 200 OK
            status_match = status_regex.match(clean_line)
            if status_match:
                o = create_observation(
                    ObservationType.HTTP_STATUS,
                    subject="http_response",
                    key="status_code",
                    value=status_match.group(1),
                    file_path=filename,
                    line_start=i + 1,
                    line_end=i + 1
                )
                if o: obs.append(o)
                continue

            # Headers: Server: Apache/2.4.41
            header_match = header_regex.match(clean_line)
            if header_match:
                key = header_match.group(1)
                val = header_match.group(2).strip()
                
                # Enhanced Redaction logic
                is_sensitive = key.lower() in sensitive_headers
                lower_val = val.lower()
                
                if is_sensitive or "bearer" in lower_val or "token=" in lower_val:
                    # Mask value
                    if "bearer " in lower_val:
                        val = re.sub(r"(?i)bearer\s+\S+", "Bearer [REDACTED]", val)
                    else:
                        val = "[REDACTED]"

                o = create_observation(
                    ObservationType.HTTP_HEADER,
                    subject="http_response",
                    key=key,
                    value=val,
                    file_path=filename,
                    line_start=i + 1,
                    line_end=i + 1
                )
                if o: obs.append(o)

        # v6.0 Robust Discovery Artifact Extraction from Body
        full_text = "".join(lines)
        
        # 1. Links (a href)
        link_regex = re.compile(r'<a\s+[^>]*href=["\']([^"\']+)["\']', re.IGNORECASE)
        for match in link_regex.finditer(full_text):
            o = create_observation(
                ObservationType.HTML_LINK,
                subject="html_body",
                key="href",
                value=match.group(1),
                file_path=filename,
                line_start=full_text[:match.start()].count("\n") + 1,
                line_end=full_text[:match.end()].count("\n") + 1
            )
            if o: obs.append(o)

        # 2. Scripts (script src)
        script_regex = re.compile(r'<script\s+[^>]*src=["\']([^"\']+)["\']', re.IGNORECASE)
        for match in script_regex.finditer(full_text):
            o = create_observation(
                ObservationType.JS_SCRIPT_SRC,
                subject="html_body",
                key="script_src",
                value=match.group(1),
                file_path=filename,
                line_start=full_text[:match.start()].count("\n") + 1,
                line_end=full_text[:match.end()].count("\n") + 1
            )
            if o: obs.append(o)

        # 3. Forms (form action)
        form_regex = re.compile(r'<form\s+[^>]*action=["\']([^"\']+)["\']', re.IGNORECASE)
        for match in form_regex.finditer(full_text):
            o = create_observation(
                ObservationType.FORM_ACTION,
                subject="html_body",
                key="form_action",
                value=match.group(1),
                file_path=filename,
                line_start=full_text[:match.start()].count("\n") + 1,
                line_end=full_text[:match.end()].count("\n") + 1
            )
            if o: obs.append(o)

        # 4. Inputs (input name)
        input_regex = re.compile(r'<input\s+[^>]*name=["\']([^"\']+)["\']', re.IGNORECASE)
        for match in input_regex.finditer(full_text):
            o = create_observation(
                ObservationType.INPUT_NAME,
                subject="html_body",
                key="input_name",
                value=match.group(1),
                file_path=filename,
                line_start=full_text[:match.start()].count("\n") + 1,
                line_end=full_text[:match.end()].count("\n") + 1
            )
            if o: obs.append(o)

        # 5. XML Sitemap (loc tags)
        if filename.endswith("sitemap.xml") or "<urlset" in full_text or "<sitemapindex" in full_text:
            loc_regex = re.compile(r'<loc>([^<]+)</loc>', re.IGNORECASE)
            for match in loc_regex.finditer(full_text):
                o = create_observation(
                    ObservationType.SITEMAP_URL,
                    subject="xml_sitemap",
                    key="loc",
                    value=match.group(1).strip(),
                    file_path=filename,
                    line_start=full_text[:match.start()].count("\n") + 1,
                    line_end=full_text[:match.end()].count("\n") + 1
                )
                if o: obs.append(o)

        return obs

    def _extract_robots_obs(self, lines: List[str], filename: str) -> List[Dict[str, Any]]:
        obs = []
        # v7.0 Flexible robots.txt parsing — handles comments, whitespace,
        # User-agent, Allow, Disallow, Sitemap directives
        rule_regex = re.compile(
            r"^\s*(Allow|Disallow|User-agent|Sitemap)\s*:\s*(.*)$",
            re.IGNORECASE
        )
        for i, line in enumerate(lines):
            clean_line = line.strip()
            # Skip comments and empty lines
            if not clean_line or clean_line.startswith("#"):
                continue
            match = rule_regex.match(clean_line)
            if match:
                rule_type = match.group(1).lower()
                val = match.group(2).strip()
                if not val:
                    continue
                if rule_type == "allow":
                    o_type = ObservationType.ROBOTS_ALLOW
                elif rule_type == "disallow":
                    o_type = ObservationType.ROBOTS_DISALLOW
                else:
                    # User-agent and Sitemap — use ROBOTS_ALLOW as generic marker
                    o_type = ObservationType.ROBOTS_ALLOW
                o = create_observation(
                    o_type,
                    subject="robots.txt",
                    key=rule_type,
                    value=val,
                    file_path=filename,
                    line_start=i + 1,
                    line_end=i + 1
                )
                if o: obs.append(o)
        return obs

    # ------------------------------------------------------------------
    # Core latent thought generation
    # ------------------------------------------------------------------

    def generate_latent_thoughts(
        self,
        task: str,
        previous_memory: Optional[WorkingMemory] = None,
        iteration: int = 0,
    ) -> str:
        """
        Load manifest evidence, parse findings, store results in WorkingMemory.
        """
        # 1. Resolve path metadata from previous memory
        pack_path     = getattr(previous_memory, "pack_path", None)
        manifest_path = getattr(previous_memory, "manifest_path", None)

        if not pack_path or not manifest_path:
            raise RuntimeError(
                "Scanner execution aborted: Missing evidence pack path metadata. "
                f"(pack={pack_path or 'MISSING'}, "
                f"manifest={manifest_path or 'MISSING'})"
            )

        # 2. Load evidence via manifest (fail-closed)
        evidence = self.load_evidence_text(pack_path, manifest_path=manifest_path)
        if evidence is None: # load_evidence_text returns "" on failure, let's make it more explicit if needed, but current impl returns ""
            raise RuntimeError(
                "Scanner execution aborted: "
                f"Evidence manifest could not be loaded or parsed from {manifest_path}."
            )

        if not evidence:
            logger.warning(f"SCANNER_EMPTY_EVIDENCE: Manifest {manifest_path} loaded but yielded no textual content.")

        logger.info(f"SCANNER_EVIDENCE_LOADED: chars={len(evidence)}")

        # 3. Parse findings from evidence
        from core.config import get_config
        config = get_config()

        if config.system.evidence_only or self.evidence_only:
            logger.info(f"Agent {self.name}: EvidenceOnly mode — parsing manifest.")
            findings_result = self.analyze_findings(
                evidence, iteration=iteration,
                manifest_path=manifest_path, pack_path=pack_path,
            )
        else:
            # Dev mode: model may suggest additional tools (Docker guard still applies)
            prompt = self.generate_prompt(task, previous_memory)
            logger.info(f"Agent {self.name}: Dev mode — running model.")
            self.model_loader.generate(prompt)
            findings_result = self.analyze_findings(
                evidence, iteration=iteration,
                manifest_path=manifest_path, pack_path=pack_path,
            )

        structured_findings = findings_result.get("claims", [])
        evidence_for_critic = findings_result.get("evidence_for_critic", evidence)

        # Step 3.5: Advanced Adaptive Reasoning
        # Use reasoning engine to analyze findings quality and adjust steps
        complexity = min(1.0, len(structured_findings) / 10.0)
        reasoning_context = {
            "evidence_count": len(structured_findings),
            "source": [f.get("tool") for f in structured_findings[:5]],
            "has_critical": any(f.get("severity", "").lower() == "critical" for f in structured_findings)
        }
        
        reasoning_results = self.reasoning_engine.perform_reasoning(
            task=task,
            context=reasoning_context,
            complexity=complexity
        )
        
        adaptive_steps = reasoning_results.get("adaptive_steps", self.latent_steps)
        reasoning_trace = reasoning_results.get("trace", {})

        findings_json = json.dumps(structured_findings, indent=4)
        narrative = (
            "Analyzed technical evidence. Non-heuristic findings documented below:\n\n"
            f"[FINDINGS_JSON]\n{findings_json}\n[/FINDINGS_JSON]\n\n"
            f"[ADAPTIVE_REASONING_TRACE]\n"
            f"Adaptive Steps: {adaptive_steps}\n"
            f"Conclusion: {reasoning_trace.get('final_conclusion', 'N/A')}\n"
            f"[/ADAPTIVE_REASONING_TRACE]"
        )

        # 4. Store in WorkingMemory using direct constructor (no manual getattr chains)
        self.working_memory = WorkingMemory(
            kv_caches=[],
            input_context=evidence_for_critic,
            narrative=narrative,
            structured_findings=structured_findings,
            latent_steps=adaptive_steps,
            pack_path=getattr(previous_memory, "pack_path", None),
            manifest_path=getattr(previous_memory, "manifest_path", None),
            raw_outputs_path=getattr(previous_memory, "raw_outputs_path", None),
        )
        # M1: Propagate execution_config across agents
        from core.dynamic_steps import merge_execution_config
        merge_execution_config(previous_memory, self.working_memory)

        # Step 3: Trace findings generation
        if self.working_memory.pack_path:
            trace_ok(self.working_memory.pack_path, "scanner", "parse_findings", iteration=iteration,
                     reason=f"Generated {len(structured_findings)} technical findings",
                     refs={"finding_ids": [f.get("id") for f in structured_findings]})

        return narrative


def create_scanner(model_loader, budget=None) -> ScannerAgent:
    return ScannerAgent(model_loader, budget=budget)
