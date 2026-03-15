import unittest
from unittest.mock import MagicMock, patch
import json
import os
import sys

# Ensure project root is in path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.attack_engine import AttackEngine
from core.attack_models import AttackCandidate, AttackSignal
from agents.scanner import ScannerAgent

class TestAttackComparison(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = AttackEngine(ctx=None)
        
        # Candidate for testing
        self.cand = AttackCandidate(
            candidate_id="test_id_123",
            endpoint="/api/login",
            method="POST",
            param_name="user",
            location="form",
            discovery_sources=["crawler"],
            source_count=1,
            evidence_count=0,
            confidence="medium",
            high_priority=True,
            attack_types=["xss"],
            preferred_engine="fuzzing_engine",
            sample_value="admin",
            priority_score=50.0
        )

    def test_summary_formatting_with_baseline(self):
        """Verify summary formatting when baseline is available."""
        signal = AttackSignal(
            candidate_id=self.cand.candidate_id,
            payload="<script>alert(1)</script>",
            baseline_status=200,
            test_status=200,
            baseline_len=400,
            test_len=450,
            baseline_reflected=False,
            test_reflected=True,
            reflection_found=True,
            error_found=False,
            signal_type="xss",
            confidence=0.9,
            evidence="Reflection found"
        )
        
        summary = self.engine._generate_attack_evidence_summary(signal, self.cand)
        
        self.assertIn("baseline_summary: status=200 len=400 reflected=no", summary)
        self.assertIn("mutant_summary: status=200 len=450 reflected=yes", summary)
        self.assertIn("response_diff_summary: status_same=200; length_delta=50; reflection_changed no->yes", summary)

    def test_summary_formatting_status_change(self):
        """Verify summary formatting when status changes."""
        signal = AttackSignal(
            candidate_id=self.cand.candidate_id,
            payload="' OR 1=1--",
            baseline_status=200,
            test_status=500,
            baseline_len=1000,
            test_len=50,
            baseline_reflected=False,
            test_reflected=False,
            reflection_found=False,
            error_found=True,
            signal_type="sqli",
            confidence=0.8,
            evidence="SQL Error"
        )
        
        summary = self.engine._generate_attack_evidence_summary(signal, self.cand)
        
        self.assertIn("baseline_summary: status=200 len=1000 reflected=no", summary)
        self.assertIn("mutant_summary: status=500 len=50 reflected=no", summary)
        self.assertIn("response_diff_summary: status_changed 200->500; length_delta=-950; reflection_same=no", summary)

    def test_placeholder_survival_no_baseline(self):
        """Verify explicit placeholders when baseline is missing."""
        signal = AttackSignal(
            candidate_id=self.cand.candidate_id,
            payload="probe",
            baseline_status=0, # Missing
            test_status=200,
            baseline_len=0,
            test_len=123,
            baseline_reflected=False,
            test_reflected=True,
            reflection_found=True,
            error_found=False,
            signal_type="echo_test",
            confidence=0.5,
            evidence="Echo"
        )
        
        summary = self.engine._generate_attack_evidence_summary(signal, self.cand)
        
        self.assertIn("baseline_summary: not_available", summary)
        self.assertIn("mutant_summary: status=200 len=123 reflected=yes", summary)
        self.assertIn("response_diff_summary: not_available", summary)

    def test_scanner_parsing_comparison_fields(self):
        """Verify ScannerAgent extracts the new comparison fields."""
        mock_model_loader = MagicMock()
        scanner = ScannerAgent(model_loader=mock_model_loader)
        
        block_content = """
[RAW_FILE name=raw_outputs/attack_test.txt tool=attack_engine sha256=abc]
[ATTACK_ENGINE_EVIDENCE]
endpoint: /api/test
method: GET
parameter: id
probe_type: xss
baseline_summary: status=200 len=100 reflected=no
mutant_summary: status=200 len=150 reflected=yes
response_diff_summary: status_same=200; length_delta=50; reflection_changed no->yes
verdict_candidate: LIKELY
reason: Reflection detected
[END_ATTACK_ENGINE_EVIDENCE]
[/RAW_FILE]
"""
        results = scanner.analyze_findings(block_content)
        claims = results.get("claims", [])
        
        self.assertEqual(len(claims), 1)
        claim = claims[0]
        self.assertEqual(claim["baseline_summary"], "status=200 len=100 reflected=no")
        self.assertEqual(claim["mutant_summary"], "status=200 len=150 reflected=yes")
        self.assertEqual(claim["response_diff_summary"], "status_same=200; length_delta=50; reflection_changed no->yes")

    def test_scanner_parsing_placeholders(self):
        """Verify ScannerAgent extracts placeholders correctly."""
        mock_model_loader = MagicMock()
        scanner = ScannerAgent(model_loader=mock_model_loader)
        
        block_content = """
[RAW_FILE name=raw_outputs/attack_test.txt tool=attack_engine sha256=abc]
[ATTACK_ENGINE_EVIDENCE]
endpoint: /api/test
method: GET
parameter: id
probe_type: xss
baseline_summary: not_available
mutant_summary: status=403 len=10 reflected=no
response_diff_summary: not_available
verdict_candidate: SAFE
reason: Forbidden
[END_ATTACK_ENGINE_EVIDENCE]
[/RAW_FILE]
"""
        results = scanner.analyze_findings(block_content)
        claims = results.get("claims", [])
        
        self.assertEqual(len(claims), 1)
        claim = claims[0]
        self.assertEqual(claim["baseline_summary"], "not_available")
        self.assertEqual(claim["mutant_summary"], "status=403 len=10 reflected=no")
        self.assertEqual(claim["response_diff_summary"], "not_available")

if __name__ == "__main__":
    unittest.main()
