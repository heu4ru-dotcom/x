"""
Integration of PostFilter into Report Generation Flow.
Enhances compliance/reporting.py with post-filter scoring before export.
"""

from dataclasses import dataclass
from typing import List, Dict, Any, Optional
import json
import logging

logger = logging.getLogger(__name__)


@dataclass
class FindingWithScore:
    """Enhanced finding with post-filter scoring and CVSS."""
    finding: Dict[str, Any]
    final_score: float  # 0..1 post-filter score
    likely_false_positive: bool
    cvss_score: Optional[float] = None  # placeholder for CVSS integration
    cvss_vector: Optional[str] = None


class ReportEnhancer:
    """Enhances reports with PostFilter scoring and CVSS vectors."""

    def __init__(self, post_filter=None):
        self.post_filter = post_filter

    def enhance_findings(self, findings: List[Dict[str, Any]]) -> List[FindingWithScore]:
        """Apply post-filter and add scoring to findings."""
        enhanced = []
        
        if self.post_filter:
            filtered = self.post_filter.filter_findings(findings)
        else:
            filtered = findings
        
        for f in filtered:
            pf = f.get("post_filter", {})
            finding_with_score = FindingWithScore(
                finding=f,
                final_score=pf.get("final_score", f.get("confidence", 0.5)),
                likely_false_positive=pf.get("likely_false_positive", False),
                cvss_score=None,  # TODO: integrate CVSS calculator
                cvss_vector=None,
            )
            enhanced.append(finding_with_score)
        
        # Sort by severity + score
        enhanced.sort(
            key=lambda x: (
                -{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
                    x.finding.get("severity", "info").lower(), 0
                ),
                -x.final_score,
            )
        )
        
        return enhanced

    def generate_report_with_scores(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate enriched report."""
        enhanced = self.enhance_findings(findings)
        
        report = {
            "metadata": {
                "enhanced": True,
                "post_filter_enabled": self.post_filter is not None,
            },
            "summary": {
                "total_findings": len(enhanced),
                "true_positives": sum(1 for e in enhanced if not e.likely_false_positive),
                "likely_false_positives": sum(1 for e in enhanced if e.likely_false_positive),
            },
            "findings_enhanced": [
                {
                    **e.finding,
                    "post_filter_score": e.final_score,
                    "likely_fp": e.likely_false_positive,
                }
                for e in enhanced
            ],
        }
        
        return report


if __name__ == "__main__":
    # Test with sample findings
    from core.post_filter import PostFilter
    
    sample = [
        {"title": "CORS", "severity": "medium", "confidence": 0.7, "evidence_source_type": "tool_generated"},
        {"title": "Low confidence finding", "severity": "low", "confidence": 0.2, "evidence_source_type": "manual"},
    ]
    
    pf = PostFilter()
    enhancer = ReportEnhancer(post_filter=pf)
    report = enhancer.generate_report_with_scores(sample)
    print(json.dumps(report, indent=2, ensure_ascii=False))
