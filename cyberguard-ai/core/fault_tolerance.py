"""
FaultTolerance — Scan persistence and recovery logic for CyberGuard-AI.

Enables the system to save checkpoints of the scan state and resume
execution from the last successful phase after an interruption.
"""

import json
import logging
import os
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

class FaultTolerance:
    """
    Handles state checkpointing and recovery.
    """

    def __init__(self, ctx: Any):
        self._ctx = ctx
        self._checkpoint_dir = os.path.join(ctx.pack_path, "checkpoints")

    def create_checkpoint(self, phase_name: str):
        """Save the current ExecutionContext state to disk."""
        os.makedirs(self._checkpoint_dir, exist_ok=True)
        checkpoint_path = os.path.join(self._checkpoint_dir, f"checkpoint_{phase_name}.json")
        
        state = {
            "phase": phase_name,
            "scan_id": self._ctx.scan_id,
            "target": self._ctx.target,
            "claims_count": len(self._ctx.all_claims),
            "evidence_count": len(self._ctx.evidence_log),
            "gate_warnings": self._ctx.gate_warnings
            # In a full impl, we'd serialize more context data
        }
        
        try:
            with open(checkpoint_path, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=2)
            logger.info(f"Checkpoint created for phase {phase_name} at {checkpoint_path}")
        except Exception as e:
            logger.error(f"Failed to create checkpoint: {e}")

    def get_last_checkpoint(self) -> Optional[Dict[str, Any]]:
        """Identify the most recent checkpoint if it exists."""
        if not os.path.exists(self._checkpoint_dir):
            return None
            
        checkpoints = sorted([c for c in os.listdir(self._checkpoint_dir) if c.startswith("checkpoint_")])
        if not checkpoints:
            return None
            
        latest_path = os.path.join(self._checkpoint_dir, checkpoints[-1])
        try:
            with open(latest_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to read checkpoint: {e}")
            return None

    def resume_supported(self, phase_name: str) -> bool:
        """Check if we can skip this phase based on existing checkpoints."""
        checkpoint = self.get_last_checkpoint()
        if not checkpoint:
            return False
            
        # If checkpoint phase is further along than requested phase, we can skip
        phases = ["RT0", "RT1", "RT2", "RT3", "RT4", "RT5"]
        try:
            cp_idx = phases.index(checkpoint["phase"])
            curr_idx = phases.index(phase_name)
            return cp_idx >= curr_idx
        except ValueError:
            return False
