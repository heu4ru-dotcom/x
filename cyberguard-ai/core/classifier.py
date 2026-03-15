
import logging
from typing import Dict, Any, List
import re

logger = logging.getLogger(__name__)

class Classification:
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    UNCONFIRMED = "UNCONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"

class EvidenceClassifier:
    """
    False-Positive Reduction Engine.
    Classifies tool output based on consensus rules and evidence markers.
    """
    
    @staticmethod
    def classify_sqlmap(stdout: str, stderr: str = "") -> Dict[str, Any]:
        """
        Classify SQLMap output.
        """
        combined = (stdout + "\n" + stderr).lower()
        
        # Rule 1: Explicit Injection confirmation
        # markers: "Parameter: ... injectable", "Type: ...", "Title: ..."
        # sqlmap usually says "Parameter: id (GET) ... Type: boolean-based blind ... Title: ..."
        
        is_injectable = "parameter:" in combined and "type:" in combined and "title:" in combined
        
        if is_injectable:
            # Sub-rule: Time-based only?
            if "technique: time-based blind" in combined and "technique: boolean-based blind" not in combined and "technique: error-based" not in combined:
                 # Time-based is tricky. If only time-based, set to LIKELY unless very distinct?
                 # For safety, let's allow it as CONFIRMED for now if sqlmap is confident, 
                 # but we might flag it later.
                 pass
            
            return {
                "classification": Classification.CONFIRMED,
                "confidence": "high",
                "reason": "SQLMap reported specific injection type and title."
            }
            
        # Rule 2: Heuristic / Likely
        if "might be injectable" in combined or "heuristic (basic) test shows" in combined:
             return {
                "classification": Classification.LIKELY,
                "confidence": "medium",
                "reason": "Heuristic test passed, but full injection not confirmed."
             }
             
        # Rule 3: False Positive Indicators
        if "all tested parameters do not appear to be injectable" in combined:
              return {
                "classification": Classification.FALSE_POSITIVE,
                "confidence": "high",
                "reason": "SQLMap explicitly failed to find injection."
             }
             
        # Default
        return {
            "classification": Classification.UNCONFIRMED,
            "confidence": "low",
            "reason": "No clear injection markers found."
        }
