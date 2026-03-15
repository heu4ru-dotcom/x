"""
Explainable Rejection Feedback for CyberGuard-AI.

When the validator rejects an observation, this module generates structured
feedback that agents can consume to self-correct in subsequent iterations.

Instead of a generic "REJECTED" status, agents receive:
    - WHY it was rejected (reason code + human-readable explanation)
    - WHERE the problem is (file path, line numbers)
    - WHAT was expected vs what was found
    - HOW to fix it (suggested correction action)

This feedback is injected into WorkingMemory for the next iteration,
allowing the Scanner/Critic to adjust their approach automatically.
"""

import logging
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Rejection Reason Codes
# ---------------------------------------------------------------------------

class RejectionReason(str, Enum):
    """Categorized rejection reasons for machine-readable feedback."""
    MISSING_RAW_REF = "MISSING_RAW_REF"
    MISSING_FILE_PATH = "MISSING_FILE_PATH"
    FILE_NOT_FOUND = "FILE_NOT_FOUND"
    EXTRACTION_FAILED = "EXTRACTION_FAILED"
    VERBATIM_MISMATCH = "VERBATIM_MISMATCH"
    TAMPER_DETECTED = "TAMPER_DETECTED"
    HMAC_INVALID = "HMAC_INVALID"
    CONFIDENCE_TOO_LOW = "CONFIDENCE_TOO_LOW"
    DUPLICATE_FINDING = "DUPLICATE_FINDING"
    SCHEMA_VIOLATION = "SCHEMA_VIOLATION"


# Human-readable explanations for each rejection reason
_EXPLANATIONS = {
    RejectionReason.MISSING_RAW_REF:
        "The observation has no raw_ref field linking it to evidence on disk.",
    RejectionReason.MISSING_FILE_PATH:
        "The raw_ref exists but contains no file path to the evidence.",
    RejectionReason.FILE_NOT_FOUND:
        "The referenced evidence file does not exist in the evidence pack.",
    RejectionReason.EXTRACTION_FAILED:
        "Could not extract the referenced lines from the evidence file.",
    RejectionReason.VERBATIM_MISMATCH:
        "The quoted evidence does not match the actual content on disk.",
    RejectionReason.TAMPER_DETECTED:
        "The evidence file has been modified since the observation was created.",
    RejectionReason.HMAC_INVALID:
        "The integrity record's HMAC signature is invalid (possible tampering).",
    RejectionReason.CONFIDENCE_TOO_LOW:
        "The observation's confidence level is below the acceptance threshold.",
    RejectionReason.DUPLICATE_FINDING:
        "This finding duplicates another already-validated observation.",
    RejectionReason.SCHEMA_VIOLATION:
        "The observation does not conform to the required schema.",
}

# Suggested actions for each rejection reason
_SUGGESTIONS = {
    RejectionReason.MISSING_RAW_REF:
        "Ensure create_observation() is used with valid file_path and line numbers.",
    RejectionReason.MISSING_FILE_PATH:
        "Check that raw_ref contains a 'file' key with the evidence file path.",
    RejectionReason.FILE_NOT_FOUND:
        "Verify the evidence file exists. Try searching in raw_outputs/ directory.",
    RejectionReason.EXTRACTION_FAILED:
        "Check line_start and line_end values. Ensure they are within file bounds.",
    RejectionReason.VERBATIM_MISMATCH:
        "Re-read the evidence file and extract the exact text. Do not paraphrase.",
    RejectionReason.TAMPER_DETECTED:
        "Evidence has been modified post-scan. Re-run the tool to regenerate evidence.",
    RejectionReason.HMAC_INVALID:
        "The integrity manifest may be corrupted. Re-sign all observations.",
    RejectionReason.CONFIDENCE_TOO_LOW:
        "Provide stronger evidence or use a more precise tool to confirm the finding.",
    RejectionReason.DUPLICATE_FINDING:
        "This finding already exists. Skip it or merge with the existing observation.",
    RejectionReason.SCHEMA_VIOLATION:
        "Use create_observation() factory to ensure schema compliance.",
}


# ---------------------------------------------------------------------------
# Feedback Data Structure
# ---------------------------------------------------------------------------

@dataclass
class RejectionFeedback:
    """
    Structured feedback for a rejected observation.
    Designed to be injected into WorkingMemory for agent self-correction.
    """
    observation_id: str
    observation_type: str
    reason: RejectionReason
    explanation: str            # Human-readable why
    suggestion: str             # How to fix
    file_path: str              # Where the problem is
    line_start: int
    line_end: int
    expected_content: str       # What was expected
    actual_content: str         # What was found
    severity: str               # "CRITICAL", "WARNING", "INFO"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["reason"] = self.reason.value
        return d

    def to_agent_prompt(self) -> str:
        """
        Format as a structured prompt block for agent consumption.
        Includes [[DATA_ONLY]] sanitization for evidence fragments (User Req Task 9).
        """
        # Sanitization: Wrap potentially unsafe content from disk/web
        sanitized_expected = f"[[DATA_ONLY: {self.expected_content[:500]} ]]" if self.expected_content else "None"
        sanitized_actual = f"[[DATA_ONLY: {self.actual_content[:500]} ]]" if self.actual_content else "None"
        
        return (
            f"[STRUCTURED_REJECTION_FEEDBACK]\n"
            f"  CODE: {self.reason.value}\n"
            f"  FINDING_ID: {self.observation_id}\n"
            f"  MANIFEST_REF: {self.file_path}\n"
            f"  EXPECTED_REPR: {sanitized_expected}\n"
            f"  ACTUAL_REPR: {sanitized_actual}\n"
            f"  FIX_HINT: {self.suggestion}\n"
            f"[/STRUCTURED_REJECTION_FEEDBACK]"
        )


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def create_feedback(
    observation: Dict[str, Any],
    reason: RejectionReason,
    expected: str = "",
    actual: str = "",
    severity: str = "WARNING",
) -> RejectionFeedback:
    """
    Create structured rejection feedback from a rejected observation.
    
    Args:
        observation: The rejected observation dict.
        reason: The categorized rejection reason.
        expected: What the validator expected to find.
        actual: What was actually found.
        severity: "CRITICAL", "WARNING", or "INFO".
    
    Returns:
        RejectionFeedback instance.
    """
    raw_ref = observation.get("raw_ref", {})
    locator = raw_ref.get("locator", {})

    feedback = RejectionFeedback(
        observation_id=observation.get("observation_id", "unknown"),
        observation_type=observation.get("observation_type", "unknown"),
        reason=reason,
        explanation=_EXPLANATIONS.get(reason, "Unknown rejection reason."),
        suggestion=_SUGGESTIONS.get(reason, "Review the observation manually."),
        file_path=raw_ref.get("file", ""),
        line_start=locator.get("line_start", 0),
        line_end=locator.get("line_end", 0),
        expected_content=expected,
        actual_content=actual,
        severity=severity,
    )

    logger.info(
        f"[FEEDBACK] {reason.value} for {feedback.observation_type} "
        f"at {feedback.file_path}:{feedback.line_start}"
    )
    return feedback


# ---------------------------------------------------------------------------
# Batch Operations
# ---------------------------------------------------------------------------

@dataclass
class ValidationReport:
    """
    Complete validation report with accepted and rejected observations.
    Includes feedback for all rejections.
    """
    total: int = 0
    accepted: int = 0
    rejected: int = 0
    feedbacks: List[RejectionFeedback] = field(default_factory=list)

    @property
    def acceptance_rate(self) -> float:
        return self.accepted / self.total if self.total > 0 else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total": self.total,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "acceptance_rate": round(self.acceptance_rate, 2),
            "feedbacks": [f.to_dict() for f in self.feedbacks],
        }

    def to_agent_context(self) -> str:
        """
        Format all feedback as a prompt block for injection into WorkingMemory.
        Agents read this to understand what went wrong and how to fix it.
        """
        if not self.feedbacks:
            return ""

        lines = [
            f"[VALIDATION REPORT: {self.rejected} rejection(s) out of {self.total}]",
        ]
        for fb in self.feedbacks:
            lines.append(fb.to_agent_prompt())
        lines.append("[/VALIDATION REPORT]")
        return "\n\n".join(lines)
