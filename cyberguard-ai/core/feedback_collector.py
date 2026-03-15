#!/usr/bin/env python
"""
Feedback Collection System: Store user validation (TP/FP) for ground truth and retraining.
"""

import json
from pathlib import Path
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List, Optional


@dataclass
class Feedback:
    """Single feedback entry."""
    finding_id: str
    user_label: str  # "TP" (True Positive) or "FP" (False Positive)
    reason: Optional[str] = None
    timestamp: str = ""
    scanner_version: str = ""
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()


class FeedbackCollector:
    """Manage feedback storage and retrieval for model retraining."""
    
    def __init__(self, feedback_dir: str = "feedback"):
        self.feedback_dir = Path(feedback_dir)
        self.feedback_dir.mkdir(exist_ok=True)
        self.feedback_file = self.feedback_dir / "feedback.jsonl"

    def add_feedback(self, fb: Feedback):
        """Append feedback entry."""
        with open(self.feedback_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(fb), ensure_ascii=False) + "\n")

    def get_all_feedback(self) -> List[Feedback]:
        """Load all feedback."""
        if not self.feedback_file.exists():
            return []
        
        fbs = []
        with open(self.feedback_file, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    data = json.loads(line)
                    fbs.append(Feedback(**data))
                except Exception:
                    continue
        return fbs

    def get_by_label(self, label: str) -> List[Feedback]:
        """Get all feedback for a specific label (TP or FP)."""
        return [fb for fb in self.get_all_feedback() if fb.user_label == label]

    def export_for_retraining(self, output_path: str):
        """Export feedback in format suitable for model retraining."""
        all_fbs = self.get_all_feedback()
        tp_count = sum(1 for fb in all_fbs if fb.user_label == "TP")
        fp_count = sum(1 for fb in all_fbs if fb.user_label == "FP")
        
        export = {
            "collected_at": datetime.now().isoformat(),
            "total_feedback": len(all_fbs),
            "tp_count": tp_count,
            "fp_count": fp_count,
            "feedback": [asdict(fb) for fb in all_fbs],
        }
        
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(export, f, ensure_ascii=False, indent=2)
        
        return export


if __name__ == "__main__":
    fc = FeedbackCollector()
    
    # Sample feedback
    fb1 = Feedback(finding_id="finding_001", user_label="TP", reason="Confirmed CORS issue")
    fb2 = Feedback(finding_id="finding_002", user_label="FP", reason="False alarm in debug comments")
    
    fc.add_feedback(fb1)
    fc.add_feedback(fb2)
    
    # Retrieve
    all_fbs = fc.get_all_feedback()
    print(f"Total feedback: {len(all_fbs)}")
    for fb in all_fbs:
        print(f"  {fb.finding_id}: {fb.user_label} - {fb.reason}")
    
    # Export for retraining
    export = fc.export_for_retraining("feedback/export.json")
    print(f"\nExported: TP={export['tp_count']}, FP={export['fp_count']}")
