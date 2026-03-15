import unittest
import json
from unittest.mock import MagicMock, patch
from agents.critic import CriticAgent
from core.latent_mas import WorkingMemory

class TestCriticValidation(unittest.TestCase):
    def setUp(self):
        self.agent = CriticAgent(model_loader=MagicMock())

    @patch("agents.critic.EvidenceCollector")
    @patch("agents.critic.verify_observation")
    def test_independent_validation_soft_rejection(self, mock_verify, mock_collector):
        # Setup: 2 findings, one valid, one missing observation (SOFT)
        findings = [
            {"id": "f1", "title": "Open Port 80", "evidence_snippet": "80/tcp open"},
            {"id": "f2", "title": "SQL Injection", "evidence_snippet": "vulnerable param=id"}
        ]
        
        mock_coll_inst = mock_collector.return_value
        # f1 matches obs1, f2 matches nothing
        mock_coll_inst.load_observations.return_value = [
            {"value": "80/tcp open", "observation_type": "PORT_OPEN", "raw_ref": "ref1"}
        ]
        
        mock_verify.return_value = (True, "80/tcp open", None)
        
        result = self.agent._validate_claims(findings, "pack_path", "evidence")
        
        self.assertEqual(len(result["validated"]), 1)
        self.assertEqual(len(result["rejected_soft"]), 1)
        self.assertEqual(result["rejected_soft"][0]["id"], "f2")
        self.assertEqual(result["summary"]["validated_ok"], 1)
        self.assertFalse(result["pipeline_integrity_loss"])

    @patch("agents.critic.EvidenceCollector")
    @patch("agents.critic.verify_observation")
    def test_integrity_rejection_majority(self, mock_verify, mock_collector):
        # Setup: 2 findings, both integrity failures (VERBATIM_MISMATCH)
        findings = [
            {"id": "f1", "title": "Port 80", "evidence_snippet": "80/tcp open"},
            {"id": "f2", "title": "Port 443", "evidence_snippet": "443/tcp open"}
        ]
        
        mock_coll_inst = mock_collector.return_value
        mock_coll_inst.load_observations.return_value = [
            {"value": "80/tcp open", "observation_type": "PORT_OPEN"},
            {"value": "443/tcp open", "observation_type": "PORT_OPEN"}
        ]
        
        # Simulate VERBATIM_MISMATCH
        mock_verify.return_value = (False, None, "VERBATIM_MISMATCH: expected X got Y")
        
        result = self.agent._validate_claims(findings, "pack_path", "evidence")
        
        self.assertEqual(len(result["validated"]), 0)
        self.assertEqual(len(result["rejected_integrity"]), 2)
        self.assertTrue(result["pipeline_integrity_loss"])

    @patch("agents.critic.EvidenceCollector")
    @patch("agents.critic.verify_observation")
    def test_mixed_rejections(self, mock_verify, mock_collector):
        # 1 valid, 1 soft, 1 integrity
        findings = [
            {"id": "v", "title": "Valid", "evidence_snippet": "OK"},
            {"id": "s", "title": "Soft", "evidence_snippet": "Soft"},
            {"id": "i", "title": "Integrity", "evidence_snippet": "Integrity"}
        ]
        
        mock_coll_inst = mock_collector.return_value
        mock_coll_inst.load_observations.return_value = [
            {"value": "OK", "observation_type": "TEST"},
            {"value": "Integrity", "observation_type": "TEST"}
        ]
        
        def mock_verify_side_effect(path, obs):
            if obs["value"] == "OK": return (True, "OK", None)
            return (False, None, "VERBATIM_MISMATCH")
            
        mock_verify.side_effect = mock_verify_side_effect
        
        result = self.agent._validate_claims(findings, "pack_path", "evidence")
        
        self.assertEqual(result["summary"]["validated_ok"], 1)
        self.assertEqual(result["summary"]["rejected_soft"], 1)
        self.assertEqual(result["summary"]["rejected_integrity"], 1)
        # 1/3 is <= 0.5, so no integrity loss
        self.assertFalse(result["pipeline_integrity_loss"])

if __name__ == "__main__":
    unittest.main()
