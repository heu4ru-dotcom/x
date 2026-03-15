
import unittest
from unittest.mock import patch, MagicMock
import sys
import os
import json
import io

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scripts.run_evidence_scan import run_deep_scan_with_evidence

class TestFailClosedContract(unittest.TestCase):

    @patch('runtimes.docker_runtime.get_docker_runtime')
    @patch('scripts.run_evidence_scan.EvidenceCollector')
    @patch('sys.stdout', new_callable=io.StringIO)
    def test_docker_unavailable(self, mock_stdout, mock_collector_cls, mock_get_docker):
        """Test 1: Docker OFF -> status failed + contract exists + exit 1"""
        # Setup Mock Docker
        mock_docker = MagicMock()
        mock_docker.is_available.return_value = False
        mock_get_docker.return_value = mock_docker
        
        # Setup Mock Collector
        mock_collector = MagicMock()
        mock_collector.pack_path = "/tmp/test_pack"
        mock_collector_cls.return_value = mock_collector

        # Expect SystemExit(1)
        with self.assertRaises(SystemExit) as cm:
            run_deep_scan_with_evidence("127.0.0.1")
        
        self.assertEqual(cm.exception.code, 1)

        # Check Output
        output = mock_stdout.getvalue()
        # print("\n[DEBUG] Docker OFF Output:\n", output)
        
        self.assertIn("SCAN_RESULT_JSON:", output)
        
        # Parse JSON
        for line in output.splitlines():
            if line.startswith("SCAN_RESULT_JSON:"):
                json_str = line.replace("SCAN_RESULT_JSON: ", "")
                data = json.loads(json_str)
                self.assertEqual(data["status"], "failed")
                self.assertEqual(data["exit_code"], 1)
                self.assertEqual(data["toolchain"]["docker_available"], False)
                self.assertIsNotNone(data["failure_reason"])

    @patch('runtimes.docker_runtime.get_docker_runtime')
    @patch('core.model_loader.ModelLoader')
    @patch('scripts.run_evidence_scan.LatentMAS')
    @patch('scripts.run_evidence_scan.EvidenceCollector')
    @patch('sys.stdout', new_callable=io.StringIO)
    def test_pipeline_crash(self, mock_stdout, mock_collector_cls, mock_mas, mock_loader_cls, mock_get_docker):
        """Test 2: Crash during pipeline -> status failed + contract exists"""
        # Setup Mock Docker (OK)
        mock_docker = MagicMock()
        mock_docker.is_available.return_value = True
        mock_get_docker.return_value = mock_docker
        
        # Setup Mock Loader (OK)
        mock_loader_instance = MagicMock()
        mock_loader_instance.load.return_value = True
        mock_loader_cls.return_value = mock_loader_instance

        # Setup Mock MAS (CRASH)
        # Note: LatentMAS is instantiated, so we assert on instance
        mock_mas_instance = MagicMock()
        # Mock the sequential_collaboration method to raise error
        mock_mas_instance.sequential_collaboration.side_effect = RuntimeError("Pipeline Exploded")
        mock_mas.return_value = mock_mas_instance

        # Setup Mock Collector
        mock_collector = MagicMock()
        mock_collector.pack_path = "/tmp/test_pack_crash"
        mock_collector_cls.return_value = mock_collector

        # Run script - expected to catch the RuntimeError inside the try block
        # But wait, we need to make sure we reach the line that calls pipeline.sequential_collaboration
        
        # We also need to mock nmap and curl or they will try to run
        with patch('core.tools.get_nmap') as mock_nmap, \
             patch('core.tools.get_curl') as mock_curl:
             
             mock_nmap_inst = MagicMock()
             mock_nmap_inst.scan.return_value = {"success": True, "metadata": {"stdout": "80/tcp open"}}
             mock_nmap.return_value = mock_nmap_inst
             
             mock_curl_inst = MagicMock()
             mock_curl_inst.head.return_value = {"metadata": {"stdout": "HTTP/1.1 200 OK\r\nServer: Test"}}
             mock_curl_inst.get.return_value = {"metadata": {"stdout": "<html>...</html>"}}
             mock_curl.return_value = mock_curl_inst

             # Expect SystemExit(1)
             with self.assertRaises(SystemExit) as cm:
                run_deep_scan_with_evidence("127.0.0.1")
        
        self.assertEqual(cm.exception.code, 1)

        # Check Output
        output = mock_stdout.getvalue()
        # print("\n[DEBUG] Crash Output:\n", output)
        
        self.assertIn("SCAN_RESULT_JSON:", output)
        
         # Parse JSON
        for line in output.splitlines():
            if line.startswith("SCAN_RESULT_JSON:"):
                json_str = line.replace("SCAN_RESULT_JSON: ", "")
                data = json.loads(json_str)
                self.assertEqual(data["status"], "failed")
                self.assertEqual(data["exit_code"], 1)
                self.assertIn("Pipeline Exploded", data["failure_reason"])

if __name__ == '__main__':
    unittest.main()
