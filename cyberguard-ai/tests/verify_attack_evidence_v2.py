import os
import sys
import logging
import unittest
from unittest.mock import MagicMock

# Ensure root directory is in sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.attack_engine import AttackEngine
from core.attack_models import AttackCandidate, AttackSignal
from agents.scanner import ScannerAgent

# Configure logging to capture markers
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tests")

class TestAttackEvidenceDeterminism(unittest.TestCase):
    
    def setUp(self):
        # Mock dependencies for ScannerAgent
        mock_loader = MagicMock()
        
        # Patch globals before instantiation if necessary, or just mock and hope
        from unittest.mock import patch
        with patch('agents.scanner.get_vector_db', return_value=MagicMock()), \
             patch('agents.scanner.get_fetcher', return_value=MagicMock()):
            self.scanner = ScannerAgent(model_loader=mock_loader)
            
        self.engine = AttackEngine(ctx=None)
        
    def test_summary_format(self):
        print("\n--- Testing AttackEngine._generate_attack_evidence_summary ---")
        cand = AttackCandidate(
            candidate_id="C1", endpoint="http://example.com/login", method="POST",
            param_name="user", location="form", discovery_sources=[], source_count=1,
            evidence_count=1, confidence="high", high_priority=True,
            attack_types=["xss"], preferred_engine="fuzz", sample_value="admin", priority_score=10.0
        )
        
        # 1. Test XSS Confirmed
        sig_xss = AttackSignal(
            candidate_id="C1", payload="<script>alert(1)</script>",
            baseline_status=200, test_status=200, reflection_found=True,
            error_found=False, signal_type="xss", confidence=0.9,
            evidence="active tags found: <script"
        )
        
        summary = self.engine._generate_attack_evidence_summary(sig_xss, cand)
        
        self.assertIn("[ATTACK_ENGINE_EVIDENCE]", summary)
        self.assertIn("[END_ATTACK_ENGINE_EVIDENCE]", summary)
        self.assertIn("endpoint: http://example.com/login", summary)
        self.assertIn("verdict_candidate: CONFIRMED", summary)
        self.assertIn("reason: Active XSS tag execution/reflection confirmed.", summary)
        print("[OK] XSS Confirmed summary matches format")

        # 2. Test SQLi Confirmed (Error)
        sig_sqli = AttackSignal(
            candidate_id="C1", payload="' OR 1=1--",
            baseline_status=200, test_status=200, reflection_found=False,
            error_found=True, signal_type="sqli", confidence=0.8,
            evidence="SQL syntax error detected"
        )
        summary_sqli = self.engine._generate_attack_evidence_summary(sig_sqli, cand)
        self.assertIn("verdict_candidate: CONFIRMED", summary_sqli)
        self.assertIn("reason: Deterministic database error induced by payload.", summary_sqli)
        print("[OK] SQLi Confirmed (Error) summary matches format")

        # 3. Test Unknown Values / Placeholders
        sig_minimal = AttackSignal(
            candidate_id="C1", payload=".",
            baseline_status=0, test_status=0, reflection_found=False,
            error_found=False, signal_type="sqli", confidence=0.1,
            evidence=""
        )
        summary_min = self.engine._generate_attack_evidence_summary(sig_minimal, cand)
        self.assertIn("baseline_summary: not_available", summary_min)
        self.assertIn("response_diff_summary: not_observed", summary_min)
        self.assertIn("verdict_candidate: INCONCLUSIVE", summary_min)
        print("[OK] Placeholders applied correctly for missing values")

    def test_scanner_parsing(self):
        print("\n--- Testing ScannerAgent structured parsing ---")
        
        structured_content = """
        [ATTACK_ENGINE_EVIDENCE]
        endpoint: http://vuln.com/search
        method: GET
        parameter: query
        probe_type: xss
        baseline_summary: Status 200
        mutant_summary: Status 200
        response_diff_summary: Reflection of <script> found
        exit_code: 0
        success: true
        verdict_candidate: CONFIRMED
        reason: Active tag reflection confirmed in body.
        [END_ATTACK_ENGINE_EVIDENCE]
        """
        
        raw_stdout = f"[RAW_FILE name=attack_raw_1.txt tool=attack_engine sha256=abc]\n{structured_content}\n[/RAW_FILE]"
        
        result = self.scanner.analyze_findings(raw_stdout)
        claims = result["claims"]
        
        # Verify result
        self.assertEqual(len(claims), 1)
        c = claims[0]
        self.assertEqual(c["type"], "xss")
        self.assertEqual(c["severity"], "High")
        self.assertEqual(c["confidence_label"], "CONFIRMED")
        self.assertEqual(c["evidence_source_type"], "attack_engine_structured")
        print("[OK] Scanner correctly prioritizes structured producer text")

    def test_scanner_fallback(self):
        print("\n--- Testing ScannerAgent fallback on malformed block ---")
        
        # Malformed block (missing required field 'parameter')
        malformed_content = """
        [ATTACK_ENGINE_EVIDENCE]
        endpoint: http://vuln.com/search
        method: GET
        probe_type: xss
        verdict_candidate: CONFIRMED
        [END_ATTACK_ENGINE_EVIDENCE]
        
        Maybe there is a suspicious reflection here.
        """
        
        raw_stdout = f"[RAW_FILE name=attack_raw_2.txt tool=attack_engine sha256=def]\n{malformed_content}\n[/RAW_FILE]"
        
        result = self.scanner.analyze_findings(raw_stdout)
        claims = result["claims"]
        
        # Should have fallen back to generic parsing or logged warning
        for c in claims:
            # Safely check for evidence_source_type
            source_type = c.get("evidence_source_type")
            self.assertNotEqual(source_type, "attack_engine_structured")
        print("[OK] Scanner correctly falls back when structured block is incomplete")

if __name__ == "__main__":
    unittest.main()
