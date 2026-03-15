"""
Test suite for Report Enhancement and Feedback Collection.
"""

import pytest
import json
from pathlib import Path
from core.report_enhancer import ReportEnhancer, FindingWithScore
from core.feedback_collector import FeedbackCollector, Feedback
from core.post_filter import PostFilter


class TestReportEnhancer:
    
    def test_enhance_findings_basic(self):
        """Test basic finding enhancement."""
        enhancer = ReportEnhancer(post_filter=None)
        findings = [
            {"title": "CORS", "severity": "medium", "confidence": 0.7},
            {"title": "Low confidence", "severity": "low", "confidence": 0.2},
        ]
        enhanced = enhancer.enhance_findings(findings)
        assert len(enhanced) == 2
        assert all(isinstance(e, FindingWithScore) for e in enhanced)

    def test_enhance_with_filter(self):
        """Test enhancement with PostFilter."""
        pf = PostFilter()
        enhancer = ReportEnhancer(post_filter=pf)
        findings = [
            {"title": "CORS", "severity": "medium", "confidence": 0.7, "evidence_source_type": "tool_generated"},
        ]
        enhanced = enhancer.enhance_findings(findings)
        assert len(enhanced) == 1
        assert hasattr(enhanced[0], "final_score")

    def test_generate_report_with_scores(self):
        """Test full report generation."""
        pf = PostFilter()
        enhancer = ReportEnhancer(post_filter=pf)
        findings = [
            {"title": "Critical issue", "severity": "critical", "confidence": 0.95, "evidence_source_type": "tool_generated"},
            {"title": "Info", "severity": "info", "confidence": 0.3, "evidence_source_type": "manual"},
        ]
        report = enhancer.generate_report_with_scores(findings)
        
        assert "metadata" in report
        assert report["metadata"]["enhanced"] is True
        assert report["summary"]["total_findings"] == 2
        assert "findings_enhanced" in report


class TestFeedbackCollector:
    
    def test_add_and_retrieve_feedback(self, tmp_path):
        """Test adding and retrieving feedback."""
        fc = FeedbackCollector(str(tmp_path / "feedback"))
        
        fb = Feedback(finding_id="test_001", user_label="TP", reason="Valid finding")
        fc.add_feedback(fb)
        
        all_fbs = fc.get_all_feedback()
        assert len(all_fbs) == 1
        assert all_fbs[0].finding_id == "test_001"
        assert all_fbs[0].user_label == "TP"

    def test_get_by_label(self, tmp_path):
        """Test filtering feedback by label."""
        fc = FeedbackCollector(str(tmp_path / "feedback"))
        
        fc.add_feedback(Feedback(finding_id="001", user_label="TP"))
        fc.add_feedback(Feedback(finding_id="002", user_label="FP"))
        fc.add_feedback(Feedback(finding_id="003", user_label="TP"))
        
        tp_fbs = fc.get_by_label("TP")
        fp_fbs = fc.get_by_label("FP")
        
        assert len(tp_fbs) == 2
        assert len(fp_fbs) == 1

    def test_export_for_retraining(self, tmp_path):
        """Test export functionality."""
        fc = FeedbackCollector(str(tmp_path / "feedback"))
        
        fc.add_feedback(Feedback(finding_id="001", user_label="TP"))
        fc.add_feedback(Feedback(finding_id="002", user_label="FP"))
        
        export_path = str(tmp_path / "export.json")
        result = fc.export_for_retraining(export_path)
        
        assert result["total_feedback"] == 2
        assert result["tp_count"] == 1
        assert result["fp_count"] == 1
        
        with open(export_path) as f:
            data = json.load(f)
        assert "feedback" in data


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
