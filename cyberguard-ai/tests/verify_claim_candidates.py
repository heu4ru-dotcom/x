import os
import sys
import unittest
import json

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agents.scanner import create_scanner
from core.model_loader import ModelLoader

class TestClaimCandidates(unittest.TestCase):
    def setUp(self):
        self.model_loader = ModelLoader()
        self.scanner = create_scanner(self.model_loader)
        self.fake_file = "test_attack_log.txt"

    def _get_claims(self, inner_content):
        # The scanner now expects [RAW_FILE name=... tool=... sha256=...] format
        raw_output = f"""
[RAW_FILE name={self.fake_file} tool=attack_engine sha256=manual_test_hash]
[ATTACK_ENGINE_EVIDENCE]
{inner_content}
[END_ATTACK_ENGINE_EVIDENCE]
[/RAW_FILE]
"""
        result = self.scanner.analyze_findings(raw_output)
        return result.get("claims", [])

    def test_candidate_none_no_change(self):
        """Verifies candidate_state: none when no material change exists."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: LIKELY
response_diff_summary: status_same=200; length_delta=0; reflection_same=no
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "none")

    def test_candidate_none_tiny_delta(self):
        """Verifies candidate_state: none when length delta is below threshold (20)."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: LIKELY
response_diff_summary: status_same=200; length_delta=5; reflection_same=no
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "none")

    def test_candidate_weak_signal(self):
        """Verifies candidate_state: weak_signal for INCONCLUSIVE + material change."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: INCONCLUSIVE
response_diff_summary: status_same=200; length_delta=50; reflection_same=no
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "weak_signal")

    def test_candidate_likely_material(self):
        """Verifies candidate_state: candidate for LIKELY + material change."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: LIKELY
response_diff_summary: status_changed 200->500; length_delta=10; reflection_same=no
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "candidate")

    def test_candidate_confirmed_status_only(self):
        """Verifies candidate_state: candidate (not strong) for CONFIRMED + status-only change."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: CONFIRMED
response_diff_summary: status_changed 200->404; length_delta=10; reflection_same=no
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "candidate")

    def test_candidate_strong_confirmed_reflection(self):
        """Verifies candidate_state: strong_candidate for CONFIRMED + reflection change."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: CONFIRMED
response_diff_summary: status_same=200; length_delta=0; reflection_changed no->yes
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "strong_candidate")

    def test_candidate_none_unavailable_diff(self):
        """Verifies candidate_state: none when diff summary is unavailable."""
        inner = """
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: CONFIRMED
response_diff_summary: not_available
"""
        claims = self._get_claims(inner)
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].get("candidate_state"), "none")

    def test_no_hallucination_non_rt3(self):
        """Verifies that non-RT3 blocks do not produce candidate_state."""
        raw_output = """
[RAW_FILE]
path: nmap_scan.txt
tool: nmap
---
Host is up (0.001s latency).
PORT   STATE SERVICE
80/tcp open  http
[/RAW_FILE]
"""
        result = self.scanner.analyze_findings(raw_output)
        claims = result.get("claims", [])
        for c in claims:
            # Findings produced by generic scanner should default to 'none' via normalize_finding
            # But they shouldn't have been processed by the RT3-specific candidate logic.
            self.assertEqual(c.get("candidate_state"), "none")
            self.assertNotEqual(c.get("evidence_source_type"), "attack_engine_structured")

    def test_malformed_rt3_block(self):
        """Verifies malformed structured blocks fall back and don't produce candidates."""
        inner = """
endpoint: /search
parameter: q
# Missing probe_type and verdict_candidate
"""
        claims = self._get_claims(inner)
        # Should fall back to generic parser or produce nothing if no generic match
        # If it falls back to generic, candidate_state should be 'none'
        for c in claims:
             self.assertEqual(c.get("candidate_state"), "none")

if __name__ == "__main__":
    unittest.main()
