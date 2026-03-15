"""
Decision Artifacts for CyberGuard-AI.
Saves per-iteration planning hypotheses and decision records to the evidence pack.

Zero Hallucination Policy v1.0:
  - Hypotheses are ADVISORY only — they do not enter findings or report.
  - Every hypothesis must reference an evidence_id from a previous iteration.
  - Decision records include budget limits and referenced evidence IDs.
"""

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


def save_planning_hypotheses(
    pack_path: str,
    iteration: int,
    hypotheses: List[Dict[str, Any]],
    agent_name: str = "planner",
) -> Optional[str]:
    """
    Save planning hypotheses for a given iteration.

    Each hypothesis should have:
      - hypothesis: str (the proposed action or claim)
      - rationale: str (why this is proposed)
      - referenced_evidence_ids: List[str] (evidence IDs from previous iterations)
      - confidence: str ("LOW" / "MEDIUM" / "HIGH")

    Returns the path to the saved file, or None on failure.
    """
    raw_dir = os.path.join(pack_path, "raw_outputs")
    os.makedirs(raw_dir, exist_ok=True)

    filename = f"planning_hypotheses_it{iteration}.json"
    filepath = os.path.join(raw_dir, filename)

    artifact = {
        "schema_version": 1,
        "artifact_type": "planning_hypotheses",
        "iteration": iteration,
        "agent": agent_name,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "hypotheses": hypotheses,
        "policy_note": "ADVISORY ONLY — these hypotheses do NOT enter findings or report.",
    }

    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(artifact, f, indent=2, ensure_ascii=True)
        logger.info(f"[DECISION] Saved {len(hypotheses)} hypotheses → {filename}")
        return filepath
    except Exception as e:
        logger.error(f"[DECISION] Failed to save hypotheses: {e}")
        return None


def save_decision_record(
    pack_path: str,
    iteration: int,
    next_actions: List[Dict[str, Any]],
    budget: Optional[Dict[str, Any]] = None,
    stop_reason: Optional[str] = None,
    agent_name: str = "adaptive_engine",
) -> Optional[str]:
    """
    Save a decision record for a given iteration.

    Each action should have:
      - action: str (what to do)
      - tool: str (which tool to use)
      - justification: str (why this action)
      - referenced_evidence_ids: List[str] (evidence IDs justifying this action)

    Returns the path to the saved file, or None on failure.
    """
    raw_dir = os.path.join(pack_path, "raw_outputs")
    os.makedirs(raw_dir, exist_ok=True)

    filename = f"decision_it{iteration}.json"
    filepath = os.path.join(raw_dir, filename)

    artifact = {
        "schema_version": 1,
        "artifact_type": "decision_record",
        "iteration": iteration,
        "agent": agent_name,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "next_actions": next_actions,
        "budget": budget or {},
        "stop_reason": stop_reason,
    }

    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(artifact, f, indent=2, ensure_ascii=True)
        logger.info(f"[DECISION] Saved decision record → {filename}")
        return filepath
    except Exception as e:
        logger.error(f"[DECISION] Failed to save decision record: {e}")
        return None
