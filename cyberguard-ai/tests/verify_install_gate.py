
import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Adjust path to import core modules
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.install_gate import InstallApprovalGate
from core.config import InstallConfig

class TestInstallApprovalGate(unittest.TestCase):
    def setUp(self):
        self.mock_collector = MagicMock()
        self.mock_collector.pack_path = "evidence_packs/test_pack"
        
        self.mock_runtime = MagicMock()
        self.mock_evidence_log = []
        
        self.config = InstallConfig(enabled=True, approval_mode="menu")
        self.gate = InstallApprovalGate(self.mock_collector, self.mock_runtime, self.mock_evidence_log, self.config)

    def test_check_tool_exists(self):
        # Mock runtime returning success
        self.mock_runtime.run_command.return_value = {"success": True, "exit_code": 0, "output": "/usr/bin/tool"}
        self.assertTrue(self.gate._check_tool_exists("tool"))
        
        # Mock runtime returning missing
        self.mock_runtime.run_command.return_value = {"success": False, "exit_code": 1, "output": ""}
        self.assertFalse(self.gate._check_tool_exists("missing_tool"))

    @patch('core.install_gate.InstallApprovalGate._prompt_user')
    def test_ensure_tool_approve_flow(self, mock_prompt):
        # 1. Tool check fails initially
        # 2. Prompt returns '1' (Approve)
        # 3. Install succeeds
        
        # Mock _check_tool_exists logic using side_effect on runtime
        # Call 1: check -> fails
        # Call 2: check -> succeeds (after install?) No, verify install isn't re-checking yet.
        
        self.mock_runtime.run_command.side_effect = [
            {"success": False, "exit_code": 1, "output": ""}, # Check 1
            {"success": True, "exit_code": 0, "output": "Installed"} # Install
        ]
        
        mock_prompt.return_value = ("1", "operator_selected")
        
        result = self.gate.ensure_tool("new_tool")
        
        self.assertTrue(result)
        self.assertTrue(self.mock_runtime.run_command.call_count >= 2)
        # Verify evidence logged
        self.assertEqual(len(self.gate.evidence_log), 2) # Request + Install Log

    @patch('core.install_gate.InstallApprovalGate._prompt_user')
    def test_ensure_tool_deny_flow(self, mock_prompt):
        # Tool check fails
        self.mock_runtime.run_command.return_value = {"success": False, "exit_code": 1, "output": ""}
        
        mock_prompt.return_value = ("2", "operator_selected")
        
        result = self.gate.ensure_tool("denied_tool")
        
        self.assertFalse(result)
        # Verify request logged but no install attempted
        # runtime called once for check
        self.assertEqual(self.mock_runtime.run_command.call_count, 1)
        self.assertEqual(len(self.gate.evidence_log), 1) # Just Request

    def test_auto_deny_mode(self):
        self.config.approval_mode = "auto-deny"
        self.gate = InstallApprovalGate(self.mock_collector, self.mock_runtime, self.mock_evidence_log, self.config)
        
        self.mock_runtime.run_command.return_value = {"success": False, "exit_code": 1, "output": ""}
        
        result = self.gate.ensure_tool("auto_denied")
        self.assertFalse(result)
        self.assertEqual(len(self.gate.evidence_log), 1)
        self.assertNotEqual(self.gate.evidence_log[0]['stdout'].find('"reason": "config_auto_deny"'), -1)

if __name__ == '__main__':
    unittest.main()
