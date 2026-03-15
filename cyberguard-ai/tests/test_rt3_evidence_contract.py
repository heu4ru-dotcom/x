import unittest
from unittest.mock import MagicMock, patch
from core.evidence_engine import EvidenceEngine
from core.attack_engine import AttackEngine
from core.sqlmap_professional import SQLMapProfessional
from core.attack_models import AttackCandidate, AttackSignal

class TestRT3Contract(unittest.TestCase):
    def setUp(self):
        self.ctx = MagicMock()
        self.ctx.pack_path = "/tmp/test_pack"
        self.ctx.evidence_log = []
        self.evidence_engine = EvidenceEngine(self.ctx)

    def test_evidence_engine_normalization(self):
        """Verify EvidenceEngine normalizes malformed records and doesn't crash."""
        malformed = [
            {"task_id": "test_1", "tool": "test_tool"} # Missing stdout, stderr, etc.
        ]
        
        # Setup mocks to prevent AttributeError
        self.evidence_engine._collector = MagicMock()
        self.ctx.scanner = MagicMock()
        
        with patch.object(self.ctx.scanner, 'extract_observations', return_value=[]) as mock_extract:
            # Should NOT crash with KeyError: 'stdout'
            self.evidence_engine.ingest_evidence(malformed, iteration=1)
            
            # Verify normalization was applied
            mock_extract.assert_called_once()
            args, kwargs = mock_extract.call_args
            self.assertEqual(kwargs['stdout'], "")
            self.assertEqual(kwargs['task_id'], "test_1")

    def test_attack_engine_emits_normalized_contract(self):
        """Verify AttackEngine produces records with the full contract."""
        with patch("time.time", return_value=12345.678):
            engine = AttackEngine(self.ctx)
            # ep is expected to be a graph node (EndpointNode)
            ep = MagicMock()
            ep.url = "http://test.com/api"
            ep.path = "/api"
            ep.candidate_id = "atk_test_1"
            
            # param is expected to be a graph node (ParameterNode)
            param = MagicMock()
            param.param_name = "id"
            
            finding = {"type": "sqli", "severity": "high", "confirmed": True, "evidence": "found it"}
            
            engine._report_evidence(ep, param, finding, "RT3")
            
            self.assertEqual(len(self.ctx.evidence_log), 1)
            ev = self.ctx.evidence_log[0]
            self.assertIn("stdout", ev)
            self.assertIn("stderr", ev)
            self.assertIn("exit_code", ev)
            self.assertIn("success", ev)
            self.assertEqual(ev["stdout"], "found it")
            self.assertTrue(ev["success"])

    async def _async_test_sqlmap(self):
        mock_docker = MagicMock()
        mock_docker.run_command.return_value = {
            "stdout": "VULNERABLE",
            "stderr": "",
            "exit_code": 0
        }
        
        scanner = SQLMapProfessional(mock_docker, "http://target.com")
        param_info = {"url": "http://target.com", "param": "id", "display_name": "target.com?id"}
        
        return await scanner._test_parameter(param_info)

    def test_sqlmap_professional_normalization(self):
        """Verify SQLMapProfessional always returns complete dict."""
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(self._async_test_sqlmap())
            
            self.assertIn("stdout", result)
            self.assertIn("stderr", result)
            self.assertIn("exit_code", result)
            self.assertIn("success", result)
            self.assertTrue(result["success"])
        finally:
            loop.close()

if __name__ == "__main__":
    unittest.main()
