
import unittest
from unittest.mock import patch, MagicMock
import sys
import os
import json
import io

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scripts.run_evidence_scan import run_deep_scan_with_evidence
from core.config import Config

class TestExplorationMode(unittest.TestCase):

    def setUp(self):
        # Setup Config for testing
        self.test_config = Config()
        self.test_config.exploration = {
            "enabled": True,
            "max_depth_iterations": 2, # Limit to 2 for test speed
            "budget_steps": 5
        }

    @patch('core.config.get_config')
    @patch('runtimes.docker_runtime.get_docker_runtime')
    @patch('core.model_loader.ModelLoader')
    @patch('scripts.run_evidence_scan.LatentMAS')
    @patch('scripts.run_evidence_scan.EvidenceCollector')
    @patch('core.tools.get_nmap')
    @patch('core.tools.get_curl')
    @patch('subprocess.run')
    @patch('sys.stdout', new_callable=io.StringIO)
    def test_zero_findings_triggers_exploration(self, mock_stdout, mock_subprocess, mock_curl, mock_nmap, mock_collector_cls, mock_mas, mock_loader_cls, mock_get_docker, mock_get_config):
        """Test: 0 findings in it0 -> Force Exploration in it1"""
        
        # Mock Config
        mock_get_config.return_value = self.test_config

        # Mock Docker (Available)
        mock_docker = MagicMock()
        mock_docker.is_available.return_value = True
        mock_get_docker.return_value = mock_docker

        # Mock Collector
        mock_collector = MagicMock()
        mock_collector.pack_path = "/tmp/test_pack_expl"
        mock_collector_cls.return_value = mock_collector

        # Mock Tools (Zero Findings)
        mock_nmap_inst = MagicMock()
        mock_nmap_inst.scan.return_value = {"success": True, "metadata": {"stdout": "All ports closed"}}
        mock_nmap.return_value = mock_nmap_inst

        mock_curl_inst = MagicMock()
        # Initial Recon (Headers, baseline, soft404)
        mock_curl_inst.head.return_value = {"metadata": {"stdout": "HTTP/1.1 200 OK\r\nServer: SafeServer"}}
        mock_curl_inst.get.return_value = {"metadata": {"stdout": "<html>Safe Content</html>"}}
        mock_curl.return_value = mock_curl_inst

        # Mock MAS Pipeline
        mock_mas_instance = MagicMock()
        mock_mas.return_value = mock_mas_instance
        
        # Iteration 0 Response: "No findings" (Refiner)
        it0_response = [
            {"role": "Scanner", "response": "No findings."}, 
            {"role": "Refiner", "response": "No critical findings. [FINDINGS_JSON]{\"claims\": []}[/FINDINGS_JSON]"}
        ]
        
        # Iteration 1 Response: "Exploration done"
        it1_response = [
            {"role": "Scanner", "response": "Exploration data analyzed."}, 
            {"role": "Refiner", "response": "Still nothing critical. [FINDINGS_JSON]{\"claims\": []}[/FINDINGS_JSON]"}
        ]
        
        mock_mas_instance.sequential_collaboration.side_effect = [it0_response, it1_response]

        # Mock Subprocess for Exploration Execution
        # We expect calls like 'curl -I -L ...'
        mock_proc = MagicMock()
        mock_proc.stdout = "Robot Check Output"
        mock_proc.stderr = ""
        mock_subprocess.return_value = mock_proc

        # RUN SCRIPT
        try:
            run_deep_scan_with_evidence("127.0.0.1")
        except SystemExit as e:
            self.assertEqual(e.code, 0)

        # CHECK VERIFICATION
        
        # 1. Verify Pipeline Logic
        # It should run 2 iterations
        self.assertEqual(mock_mas_instance.sequential_collaboration.call_count, 2)
        
        # 2. Verify Subprocess calls (Exploration) happened
        # The library defines tasks for it1. Check if subprocess was called.
        self.assertTrue(mock_subprocess.called)
        
        # Check specific exploration commands
        # ExplorationLibrary Iteration 1 has 'curl -L {target}/robots.txt'
        calls = [args[0] for args, _ in mock_subprocess.call_args_list]
        flattened_calls = []
        for c in calls:
            if isinstance(c, list): flattened_calls.extend(c)
            else: flattened_calls.append(c)
            
        # Just check if we saw 'robots.txt' in any command arg
        has_robots = any('robots.txt' in str(c) for c in flattened_calls)
        self.assertTrue(has_robots, "Exploration should have checked robots.txt")

        # 3. Verify Manifest Update for Exploration
        # collect_raw_outputs should be called for initial recon AND exploration
        # We expect at least 2 calls (it0 recon, it1 exploration)
        self.assertGreaterEqual(mock_collector.collect_raw_outputs.call_count, 2)
        
if __name__ == '__main__':
    unittest.main()
