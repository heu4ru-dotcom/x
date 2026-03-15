import unittest
import os
from unittest.mock import MagicMock
from core.attack_engine import AttackEngine
from core.sqlmap_professional import SQLMapProfessional
from core.evidence_collector import EvidenceCollector

class TestRT3TextualEvidenceMaterialization(unittest.TestCase):
    def setUp(self):
        self.ctx = MagicMock()
        self.ctx.evidence_log = []
        self.ctx.base_url = "http://localhost"
        self.ctx.pack_path = "tmp_test_pack"
        os.makedirs(os.path.join(self.ctx.pack_path, "raw_outputs"), exist_ok=True)
        self.collector = EvidenceCollector(base_dir="tmp_test_pack", target="localhost", scan_id="test_scan")
        self.collector.pack_path = self.ctx.pack_path

    def test_attack_engine_evidence_non_empty(self):
        engine = AttackEngine(self.ctx)
        cand = MagicMock()
        cand.endpoint = "/api/test"
        cand.param_name = "id"
        cand.location = "query"
        cand.method = "GET"
        cand.attack_types = ["sqli"]
        signal = MagicMock()
        signal.signal_type = "sqli"
        signal.payload = "' OR 1=1 --"
        signal.evidence = "No vulnerability found"
        signal.confidence = 0.2
        signal.candidate_id = "test_candidate"
        signal.stdout = ""
        signal.stderr = ""
        signal.exit_code = 0
        engine._register_signal_as_vuln(signal, cand)
        ev = self.ctx.evidence_log[-1]
        self.assertTrue(len(ev["stdout"]) > 0)
        self.assertIn("Target Endpoint", ev["stdout"])
        self.assertIn("Verdict", ev["stdout"])

    def test_sqlmap_no_findings_textual_summary(self):
        sqlmap = SQLMapProfessional(MagicMock())
        param_info = {"endpoint": "/api/test", "name": "id"}
        result = sqlmap._test_parameter(param_info)
        if hasattr(result, "__await__"):
            import asyncio
            result = asyncio.run(result)
        self.assertTrue(len(result["stdout"]) > 0)
        self.assertIn("Target Endpoint", result["stdout"])
        self.assertIn("Verdict", result["stdout"])

    def test_manifest_evidence_non_empty(self):
        # Simulate evidence collector writing evidence
        self.collector.add_raw_evidence("rt3_attack_engine_0.txt", "Some evidence text")
        self.collector.add_raw_evidence("rt3_attack_engine_1.txt", " ")
        with open(os.path.join(self.ctx.pack_path, "raw_outputs", "rt3_attack_engine_0.txt"), "r") as f:
            content = f.read()
            self.assertTrue(len(content.strip()) > 0)
        with open(os.path.join(self.ctx.pack_path, "raw_outputs", "rt3_attack_engine_1.txt"), "r") as f:
            content = f.read()
            self.assertIn("EMPTY_EVIDENCE", content)

if __name__ == "__main__":
    unittest.main()
