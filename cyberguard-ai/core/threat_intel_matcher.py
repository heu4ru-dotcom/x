import logging
from typing import Dict, Any, List, Set, Optional
from core.threat_intel_core import ThreatIntelCore

logger = logging.getLogger(__name__)

class ThreatIntelMatcher:
    """ Matches normalized findings against stored threat intelligence. """

    def __init__(self, intel_core: Optional[ThreatIntelCore] = None):
        self.intel_core = intel_core or ThreatIntelCore()

    def match_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculates local threat-intel matches for a normalized finding.
        Returns the finding with updated enrichment fields.
        """
        # Exact and canonical inputs only
        indicators = self._extract_indicators(finding)
        
        matches = []
        # Query for each indicator
        for cve in indicators["cve_ids"]:
            matches.extend(self.intel_core.query_by_cve(cve))
        
        for cwe in indicators["cwe_ids"]:
            matches.extend(self.intel_core.query_by_cwe(cwe))
            
        for tech in indicators["attack_techniques"]:
            matches.extend(self.intel_core.query_by_attack_technique(tech))

        # 1. Deduplicate by record_id to avoid inflating counts
        seen_ids = set()
        unique_matches = []
        for m in matches:
            if m["record_id"] not in seen_ids:
                seen_ids.add(m["record_id"])
                unique_matches.append(m)

        # 2. Sort unique_matches deterministically for stable output
        # Rule: sort by record_id asciibetical
        unique_matches.sort(key=lambda x: x["record_id"])

        # 3. Consolidate results
        matched_sources = sorted(list(set(m["source"] for m in unique_matches)))
        matched_cves = sorted(list(set(cve for m in unique_matches for cve in m.get("cve_ids", []))))
        matched_cwes = sorted(list(set(cwe for m in unique_matches for cwe in m.get("cwe_ids", []))))
        matched_techniques = sorted(list(set(t for m in unique_matches for t in m.get("attack_techniques", []))))
        known_exploited = any(m.get("known_exploited") for m in unique_matches)

        # Conservative priority hint
        priority_hint = None
        if known_exploited:
            priority_hint = "Exploited"
        elif any(m.get("severity") == "Critical" for m in unique_matches):
            priority_hint = "High Severity Intel"

        # Calculate technical priority score (Phase 2 - Step 5)
        intel_priority_score = self._calculate_priority_score(unique_matches, indicators)

        # Update finding with deterministic technical outputs
        finding["intel_matches"] = [m["record_id"] for m in unique_matches]
        finding["intel_match_count"] = len(unique_matches)
        finding["matched_sources"] = matched_sources
        finding["known_exploited_match"] = known_exploited
        finding["matched_cves"] = matched_cves
        finding["matched_cwes"] = matched_cwes
        finding["matched_attack_techniques"] = matched_techniques
        finding["intel_priority_hint"] = priority_hint
        finding["intel_priority_score"] = intel_priority_score

        return finding

    def _calculate_priority_score(self, unique_matches: List[Dict[str, Any]], indicators: Dict[str, List[str]]) -> int:
        """ Calculates a conservative deterministic priority score. """
        if not unique_matches:
            return 0

        # 1. Base Score (Strongest Signal Only)
        base_score = 0
        if any(m.get("known_exploited") for m in unique_matches):
            base_score = 100
        else:
            # Map severity to score
            sev_map = {"Critical": 80, "High": 60, "Medium": 40, "Low": 20}
            max_sev = 0
            for m in unique_matches:
                score = sev_map.get(m.get("severity"), 0)
                if score > max_sev:
                    max_sev = score
            base_score = max_sev

        # 2. Additive Bonuses (Subordinate to base)
        bonus = 0
        if indicators.get("cve_ids"):
            bonus += 10
        if indicators.get("attack_techniques"):
            bonus += 5
        if indicators.get("cwe_ids"):
            bonus += 2
        
        return base_score + bonus

    def _extract_indicators(self, finding: Dict[str, Any]) -> Dict[str, List[str]]:
        """ Safely extracts matchable indicators from a finding. """
        indicators = {
            "cve_ids": [],
            "cwe_ids": [],
            "attack_techniques": []
        }
        
        # Safe extraction helper
        def get_list(key: str) -> List[str]:
            val = finding.get(key)
            if not val: return []
            if isinstance(val, list): return [str(v) for v in val if v]
            return [str(val)]

        indicators["cve_ids"] = get_list("cve_ids")
        indicators["cwe_ids"] = get_list("cwe_ids")
        indicators["attack_techniques"] = get_list("attack_techniques")
        
        # Basic cleanup
        for k in indicators:
            indicators[k] = list(set(i.strip() for i in indicators[k] if isinstance(i, str) and i.strip()))
            
        return indicators
