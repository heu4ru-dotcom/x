
import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Adjust path to import core modules
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.install_gate import InstallApprovalGate
from core.config import InstallConfig

class TestInstallApprovalGateMemory(unittest.TestCase):
    def setUp(self):
        self.mock_collector = MagicMock()
        self.mock_collector.pack_path = "evidence_packs/test_pack"
        
        self.mock_runtime = MagicMock()
        self.mock_evidence_log = []
        
        self.config = InstallConfig(enabled=True, approval_mode="menu")
        self.gate = InstallApprovalGate(self.mock_collector, self.mock_runtime, self.mock_evidence_log, self.config)

    @patch('core.install_gate.InstallApprovalGate._prompt_user')
    def test_tool_memory_approve(self, mock_prompt):
        # 1. First call: Prompt returns '5' (Approve This Tool)
        # Mock runtime: Check fails, Install succeeds
        self.mock_runtime.run_command.side_effect = [
            {"success": False, "exit_code": 1, "output": ""}, # Check 1
            {"success": True, "exit_code": 0, "output": "Installed"} # Install 1
        ]
        
        mock_prompt.return_value = ("5", "operator_selected")
        
        # Action 1
        result1 = self.gate.ensure_tool("mem_tool")
        self.assertTrue(result1)
        self.assertIn("mem_tool", self.gate.tool_approve_set)
        
        # 2. Second call: Should NOT prompt, just approve (and try install again effectively, or check)
        # In implementation: check calls runtime -> if fails -> handle missing -> check memory -> approve -> install
        # So we expect another install call sequence if check fails again (simulating persistent need)
        
        self.mock_runtime.run_command.side_effect = [
            {"success": False, "exit_code": 1, "output": ""}, # Check 2
            {"success": True, "exit_code": 0, "output": "Installed Again"} # Install 2
        ]
        
        # Reset prompt mock to ensure it wasn't called
        mock_prompt.reset_mock()
        
        # Action 2
        result2 = self.gate.ensure_tool("mem_tool")
        self.assertTrue(result2)
        mock_prompt.assert_not_called()
        
    @patch('core.install_gate.InstallApprovalGate._prompt_user')
    def test_tool_memory_deny(self, mock_prompt):
        # 1. First call: Prompt returns '6' (Deny This Tool)
        self.mock_runtime.run_command.return_value = {"success": False, "exit_code": 1, "output": ""}
        mock_prompt.return_value = ("6", "operator_selected")
        
        result1 = self.gate.ensure_tool("bad_tool")
        self.assertFalse(result1)
        self.assertIn("bad_tool", self.gate.tool_deny_set)
        
        # 2. Second call: Auto-deny, no prompt
        mock_prompt.reset_mock()
        result2 = self.gate.ensure_tool("bad_tool")
        self.assertFalse(result2)
        mock_prompt.assert_not_called()

if __name__ == '__main__':
    unittest.main()
