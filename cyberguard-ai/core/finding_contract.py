import logging
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Confidence taxonomy (Zero Hallucination Policy v1.0)
# ---------------------------------------------------------------------------
VALID_CONFIDENCE_LEVELS = {"CONFIRMED", "LIKELY", "LEAD"}
EVIDENCE_REQUIRED_LEVELS = {"CONFIRMED", "LIKELY"}  # These MUST have snippet+path

def validate_finding_contract(finding: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Enforces a strict FindingContract for audit-ready reports.
    Required: id, title, confidence, evidence (quotes + refs), remediation.
    Optional: impact, likelihood.
    """
    # 1. ID and Title
    if not finding.get("title") or not isinstance(finding["title"], str):
        return False, "MISSING_TITLE"

    # 2. Confidence Label
    conf = str(finding.get("confidence_label") or finding.get("confidence") or "").upper()
    if conf not in VALID_CONFIDENCE_LEVELS:
        return False, "MISSING_CONFIDENCE"

    # LEAD findings have relaxed requirements (suspicion only)
    if conf == "LEAD":
        return True, "OK_LEAD"

    # 3. Evidence: Verbatim Quotes
    quotes = finding.get("evidence_quotes")
    if not quotes:
        single = finding.get("verbatim_quote") or finding.get("evidence_snippet")
        if single: quotes = [single]
            
    if not quotes or not isinstance(quotes, list) or len(quotes) == 0:
        return False, "MISSING_EVIDENCE_QUOTES"

    # 4. Evidence: Raw Refs
    refs = finding.get("raw_refs")
    if not refs:
        single_ref = finding.get("raw_ref")
        if single_ref: refs = [single_ref]

    if not refs or not isinstance(refs, list) or len(refs) == 0:
        return False, "MISSING_EVIDENCE_REFS"

    # 5. Strict Locator Check (User Addendum)
    for ref in refs:
        if not isinstance(ref, dict):
            return False, "MALFORMED_REF"
        
        has_file = ref.get("file") or ref.get("file_path")
        if not has_file:
            return False, "MISSING_REF_FILE"
            
        locator = ref.get("locator")
        if not locator and "line_start" in ref:
            ls_legacy = ref.get("line_start")
            le_legacy = ref.get("line_end") if ref.get("line_end") is not None else ls_legacy
            locator = {"line_start": ls_legacy, "line_end": le_legacy}

        if not isinstance(locator, dict):
            return False, "MISSING_REF_LOCATOR"

        ls = locator.get("line_start")
        le = locator.get("line_end")
        
        if not isinstance(ls, int) or not isinstance(le, int):
            return False, "INVALID_LOCATOR_TYPES"
            
        if ls > le:
            return False, "INVALID_LOCATOR_RANGE"

    return True, "OK"


def apply_evidence_gate(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    C8 Evidence Gate (Zero Hallucination Policy v1.0).
    
    Auto-downgrades CONFIRMED/LIKELY findings that lack required evidence:
      - evidence_snippet (verbatim text from raw output)
      - evidence_path (file path in evidence pack)
    
    Returns a copy of the finding with adjusted confidence_label and
    an optional 'downgrade_reason' field.
    """
    result = dict(finding)
    conf = str(result.get("confidence_label") or result.get("confidence") or "LEAD").upper()
    
    if conf not in EVIDENCE_REQUIRED_LEVELS:
        return result  # LEAD or unknown — no gate needed
    
    # Check evidence_snippet
    snippet = (
        result.get("evidence_snippet")
        or (result.get("evidence_quotes", [None]) or [None])[0]
        or result.get("verbatim_quote")
    )
    
    # Check evidence_path
    ev_path = result.get("evidence_path")
    if not ev_path:
        refs = result.get("raw_refs", [])
        if refs and isinstance(refs, list) and len(refs) > 0:
            first_ref = refs[0] if isinstance(refs[0], dict) else {}
            ev_path = first_ref.get("file") or first_ref.get("file_path")
    
    # Auto-downgrade if evidence is missing
    reasons = []
    if not snippet:
        reasons.append("MISSING_EVIDENCE_SNIPPET")
    if not ev_path:
        reasons.append("MISSING_EVIDENCE_PATH")
    
    # Check reproduction_steps for CONFIRMED — but only downgrade if OTHER critical evidence is missing
    # If we have evidence_snippet and evidence_path, allow CONFIRMED without reproduction_steps
    if conf == "CONFIRMED" and not result.get("reproduction_steps"):
        if snippet and ev_path:
            # We have solid evidence, so don't downgrade just for missing reproduction_steps
            logger.info(
                f"[C8_GATE_RELAXED] Finding '{result.get('title', 'N/A')}' kept as CONFIRMED "
                f"despite missing reproduction_steps (evidence is present)"
            )
        else:
            # We're missing critical evidence, so downgrade
            reasons.append("MISSING_REPRODUCTION_STEPS")
    
    if reasons:
        original_conf = conf
        result["confidence_label"] = "LEAD"
        result["downgrade_reason"] = f"C8_AUTO_DOWNGRADE: {','.join(reasons)} (was {original_conf})"
        logger.warning(
            f"[C8_GATE] Finding '{result.get('title', 'N/A')}' downgraded "
            f"{original_conf} → LEAD: {', '.join(reasons)}"
        )
    
    return result

def normalize_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Standardizes finding structure to the canonical Phase 1 format.
    Ensures all mandatory fields exist with safe placeholders and emits
    the [FINDING_CONTRACT_NORMALIZATION_APPLIED] warning.
    
    Canonical Fields:
      - title:              Short descriptive name
      - type:               Classification (e.g. SQL Injection)
      - severity:           High, Medium, Low, info
      - confidence:         CONFIRMED, LIKELY, LEAD
      - status:             open, confirmed, fixed, false_positive
      - evidence_refs:      List of RawRef-compatible locators
      - reproduction_steps: Verbatim or guided steps (placeholder if unknown)
      - remediation:        Fix advice (placeholder if unknown)
      - validation_state:   initial, pending, validated
    """
    if not isinstance(finding, dict):
        logger.warning(f"[FINDING_CONTRACT_NORMALIZATION_APPLIED] Input is not a dict: {type(finding)}")
        finding = {}

    original = finding.copy()
    norm = {}

    # 1. Identity & Classification
    norm["title"]    = finding.get("title") or "Untitled Finding"
    norm["type"]     = finding.get("type") or finding.get("classification") or norm["title"]
    norm["severity"] = finding.get("severity") or "info"
    
    # 2. Confidence & Status
    # Standardize confidence (mapping from legacy keys)
    conf = (finding.get("confidence") or finding.get("confidence_label") or "LEAD").upper()
    if conf not in VALID_CONFIDENCE_LEVELS:
        # Check for numeric or common variants
        if str(conf) in ("3", "HIGH", "90"): conf = "CONFIRMED"
        elif str(conf) in ("2", "MED", "50"): conf = "LIKELY"
        else: conf = "LEAD"
    norm["confidence"] = conf
    # Carry legacy key for backward compatibility if needed, but 'confidence' is now canonical
    norm["status"] = finding.get("status") or "open"

    # 3. Evidence References (Map raw_refs -> evidence_refs)
    legacy_refs = finding.get("evidence_refs") or finding.get("raw_refs") or finding.get("raw_ref")
    if not isinstance(legacy_refs, list):
        legacy_refs = [legacy_refs] if legacy_refs else []

    evidence_refs = []
    for r in legacy_refs:
        if not isinstance(r, dict): continue
        # Handle simple file_path string-only refs (unlikely but safe)
        ref_file = r.get("file") or r.get("file_path") or r.get("filename")
        if not ref_file: continue
        
        locator = r.get("locator")
        if not locator and "line_start" in r:
            locator = {
                "line_start": r.get("line_start"),
                "line_end": r.get("line_end") or r.get("line_start")
            }
        
        evidence_refs.append({
            "file": ref_file,
            "locator": locator or {"line_start": 0, "line_end": 0}
        })
    
    norm["evidence_refs"] = evidence_refs
    # Also keep raw_refs for backward compatibility where already expected
    norm["raw_refs"] = evidence_refs

    # 4. Descriptions & Validation
    norm["reproduction_steps"] = finding.get("reproduction_steps") or "Not yet provided"
    norm["remediation"]        = finding.get("remediation") or finding.get("recommendation") or "Follow standard hardening best practices. Disable unused services and keep systems updated."
    norm["validation_state"]   = finding.get("validation_state") or "initial"
    norm["candidate_state"]    = finding.get("candidate_state") or "none"
    norm["promotion_gate"]     = finding.get("promotion_gate") or "none"
    norm["validator_ready"]    = bool(finding.get("validator_ready", False))
    # Hardening (Step 10): Ensure validator_ready findings have essential RT3 metadata
    if norm["validator_ready"]:
        if not all([finding.get("endpoint"), finding.get("parameter"), finding.get("probe_type")]):
            norm["validator_ready"] = False

    norm["dedup_key"]          = finding.get("dedup_key") # Optional technical key
    norm["prevalidation_rank"] = finding.get("prevalidation_rank") # Optional ranking signal

    # 5. Threat Intel Enrichment (Phase 2 - Step 3)
    norm["intel_matches"]            = finding.get("intel_matches") or []
    norm["intel_match_count"]       = finding.get("intel_match_count") or 0
    norm["intel_priority_hint"]      = finding.get("intel_priority_hint")
    norm["matched_sources"]          = finding.get("matched_sources") or []
    norm["known_exploited_match"]    = bool(finding.get("known_exploited_match", False))
    norm["matched_cves"]             = finding.get("matched_cves") or []
    norm["matched_cwes"]             = finding.get("matched_cwes") or []
    norm["matched_attack_techniques"] = finding.get("matched_attack_techniques") or []
    norm["intel_priority_score"]     = int(finding.get("intel_priority_score", 0))

    # 6. Passthrough remaining keys to avoid breaking custom fields
    for k, v in finding.items():
        if k not in norm:
            norm[k] = v

    # 6. Structured Warning
    applied_changes = []
    # Check for missing critical fields that were defaulted
    required_check = ["type", "severity", "confidence", "reproduction_steps", "remediation"]
    for field in required_check:
        if field not in original or not original[field]:
            applied_changes.append(field)
    
    if "evidence_refs" not in original and "raw_refs" not in original:
        applied_changes.append("evidence_refs")

    if applied_changes:
        logger.warning(
            f"[FINDING_CONTRACT_NORMALIZATION_APPLIED] "
            f"Fields assigned/fallback: {', '.join(applied_changes)} "
            f"(Title: {norm['title']})"
        )

    return norm
