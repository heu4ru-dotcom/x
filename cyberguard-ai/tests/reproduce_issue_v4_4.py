
import sys
import os
import unittest
from unittest.mock import MagicMock, patch

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from runtimes.docker_runtime import DockerRuntime, ToolRiskClassifier, ToolCategory

class TestDockerRuntimeContract(unittest.TestCase):
    
    @patch("runtimes.docker_runtime.docker")
    def test_run_command_contract(self, mock_docker):
        # Mock Docker Client and Container
        mock_client = MagicMock()
        mock_docker.from_env.return_value = mock_client
        
        runtime = DockerRuntime(profile="minimal")
        runtime.client = mock_client
        
        # Test 1: Availability Check (fail)
        runtime.is_available = MagicMock(return_value=False)
        res = runtime.run_command("echo test")
        self.assertIn("exit_code", res)
        self.assertEqual(res["exit_code"], 127) # Default fail
        self.assertIn("output", res)
        
        # Test 2: Availability Check (pass) + Execution
        runtime.is_available = MagicMock(return_value=True)
        # Mock Config to bypass guards for simplicity or mock allow
        with patch("core.config.get_config") as mock_get_cfg:
             mock_cfg = MagicMock()
             mock_cfg.system.production_mode = False # Disable Prod Guard for this test
             mock_cfg.redteam_mode.enabled = False
             mock_get_cfg.return_value = mock_cfg
             
             # Mock Container exec_run
             mock_container = MagicMock()
             mock_client.containers.create.return_value = mock_container
             mock_container.exec_run.return_value = MagicMock(exit_code=0, output=b"test output")
             
             res = runtime.run_command("echo test")
             
             print(f"Result Keys: {res.keys()}")
             self.assertIn("exit_code", res)
             self.assertEqual(res["exit_code"], 0)
             self.assertIn("output", res)
             self.assertEqual(res["output"], "test output")
             self.assertIn("metadata", res)

    @patch("core.config.get_config")
    def test_red_team_log_json(self, mock_get_cfg):
        # Test for JSON Shadowing UnboundLocalError
        runtime = DockerRuntime(profile="minimal")
        
        mock_cfg = MagicMock()
        mock_cfg.system.data_dir = MagicMock()
        mock_cfg.system.data_dir.exists.return_value = False # Force skip try block
        # If exists() returns a Path object in real life, but here we mock it.
        # Logic: if log_path.exists(): try: import json... 
        # We want to test the case where log_path.exists() is FALSE (or TRUE but read fails)
        # so that we reach json.dumps() without hitting the import line if it was local.
        
        # We need a proper Path mock that has / operator
        from pathlib import Path
        mock_cfg.system.data_dir = Path("g:/shanon ai agent/cyberguard-ai/data") 
        mock_get_cfg.return_value = mock_cfg
        
        # We need to mock open to not fail if we want to test append, 
        # OR just ensure it doesn't crash with NameError on json module.
        
        # Verify json module availability
        try:
            runtime._log_red_team_action("TEST-ENG", "sqlmap", "cmd", True, "offensive")
        except RuntimeError:
            # It might fail on file writing if data dir doesn't exist, but that's runtime error, not NameError
            pass
        except UnboundLocalError as e:
            self.fail(f"UnboundLocalError raised: {e}")
        except Exception as e:
            print(f"Caught expected runtime error: {e}")

if __name__ == "__main__":
    unittest.main()
