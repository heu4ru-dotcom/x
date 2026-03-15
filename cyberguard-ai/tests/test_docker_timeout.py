import unittest
from unittest.mock import MagicMock
from runtimes.docker_runtime import DockerRuntime
import time

class TestDockerTimeout(unittest.TestCase):
    def setUp(self):
        # We need a real DockerRuntime or a very good mock that uses the thread logic
        self.runtime = DockerRuntime(profile="minimal")
        if not self.runtime.is_available():
            self.skipTest("Docker not available")

    def test_exec_timeout_enforced(self):
        """Verify that a long-running command in a persistent session times out correctly."""
        self.runtime.start_session(session_id="test_timeout_session")
        try:
            start_time = time.time()
            # Run a sleep 30 command with a 3s timeout
            res = self.runtime.run_command("sleep 30", timeout=3)
            duration = time.time() - start_time
            
            self.assertFalse(res["success"])
            self.assertEqual(res["error"], "DOCKER_EXEC_TIMEOUT")
            self.assertLess(duration, 10, "Timeout enforcement took too long!")
            self.assertTrue(res["metadata"].get("timeout_enforced"))
        finally:
            self.runtime.stop_session()

    def test_ephemeral_timeout_enforced(self):
        """Verify that an ephemeral container execution also times out."""
        start_time = time.time()
        res = self.runtime.run_command("sleep 30", timeout=3)
        duration = time.time() - start_time
        
        self.assertFalse(res["success"])
        self.assertEqual(res["error"], "DOCKER_EXEC_TIMEOUT")
        self.assertLess(duration, 10, "Timeout enforcement took too long!")

if __name__ == "__main__":
    unittest.main()
