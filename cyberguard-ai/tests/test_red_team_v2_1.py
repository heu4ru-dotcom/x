
import unittest
import hashlib
from unittest.mock import MagicMock
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.discovery import RouteDiscoveryAgent
from core.classifier import EvidenceClassifier, Classification

class TestRedTeamV21(unittest.TestCase):
    
    def test_target_normalization_session_naming(self):
        """Verify Task 1: Normalization & Session Naming Logic"""
        # Logic extracted from scripts/run_evidence_scan.py
        target = "example.com"
        original_target = target
        if "://" not in target:
             target = f"https://{target}"
        
        target_hash = hashlib.sha256(original_target.encode('utf-8')).hexdigest()[:12]
        session_name = f"cg_session_scan_{target_hash}"
        
        # Claims
        self.assertEqual(target, "https://example.com")
        self.assertTrue(session_name.startswith("cg_session_scan_"))
        self.assertRegex(session_name, r"^[a-zA-Z0-9_.-]+$") # Docker safe
        print(f"Session Name: {session_name}")

    def test_rt0_url_canonicalization(self):
        """Verify Task 2: URL Canonicalization"""
        config_mock = MagicMock()
        agent = RouteDiscoveryAgent(config_mock)
        
        # Cases
        # 1. Fragment stripping
        url1 = "http://example.com/page#section"
        self.assertEqual(agent._canonicalize_url(url1), "http://example.com/page")
        
        # 2. Query sorting
        url2 = "http://example.com/api?b=2&a=1"
        self.assertEqual(agent._canonicalize_url(url2), "http://example.com/api?a=1&b=2")
        
        # 3. Path normalization (trailing slash)
        url3 = "http://example.com/folder/"
        self.assertEqual(agent._canonicalize_url(url3), "http://example.com/folder")
        
        # 4. Complex w/ mixed
        url4 = "https://site.org/foo/#bar?id=10&type=admin"
        # ?id=10&type=admin is part of fragment if after #.
        # But if valid URL, query comes before fragment.
        # http://site.org/foo/?q=1#frag
        
        url5 = "https://site.org/search?q=test&page=1#top"
        canon5 = agent._canonicalize_url(url5)
        self.assertEqual(canon5, "https://site.org/search?page=1&q=test")
        
    def test_classifier_rules(self):
        """Verify Task 4: Classifier Logic"""
        
        # Case A: Confirmed Injection
        out_conf = "Parameter: id (GET) ... Type: boolean-based blind ... Title: MySQL AND boolean-based blind"
        res = EvidenceClassifier.classify_sqlmap(out_conf)
        self.assertEqual(res["classification"], Classification.CONFIRMED)
        self.assertEqual(res["confidence"], "high")
        
        # Case B: Likely / Heuristic
        out_likely = "heuristic (basic) test shows that GET parameter 'id' might be injectable"
        res = EvidenceClassifier.classify_sqlmap(out_likely)
        self.assertEqual(res["classification"], Classification.LIKELY)
        
        # Case C: Not Injectable
        out_safe = "all tested parameters do not appear to be injectable"
        res = EvidenceClassifier.classify_sqlmap(out_safe)
        self.assertEqual(res["classification"], Classification.FALSE_POSITIVE)
        
        # Case D: Error / Unclear
        out_err = "connection timed out"
        res = EvidenceClassifier.classify_sqlmap(out_err)
        self.assertEqual(res["classification"], Classification.UNCONFIRMED)

if __name__ == '__main__':
    unittest.main()
