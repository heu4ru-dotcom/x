import unittest
import os
import sys

# Ensure project root is in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.tool_adapters.nmap_adapter import NmapAdapter

class TestNmapAdapter(unittest.TestCase):
    def setUp(self):
        self.adapter = NmapAdapter()

    def test_parse_lf(self):
        stdout = "PORT    STATE    SERVICE\n80/tcp  open     http\n443/tcp open     https"
        observations = self.adapter.parse("", "test.txt", stdout)
        
        self.assertEqual(len(observations), 2)
        self.assertEqual(observations[0]["value"], "open")
        self.assertEqual(observations[0]["meta"]["verbatim_text"], "80/tcp  open     http")
        self.assertEqual(observations[1]["meta"]["verbatim_text"], "443/tcp open     https")

    def test_parse_crlf(self):
        # Simulated Docker TTY output with \r\r\n
        stdout = "PORT    STATE    SERVICE\r\r\n80/tcp  open     http\r\r\n443/tcp open     https\r\r\n"
        observations = self.adapter.parse("", "test.txt", stdout)
        
        self.assertEqual(len(observations), 2)
        # The split("\n") should leave "80/tcp  open     http\r\r"
        self.assertEqual(observations[0]["meta"]["verbatim_text"], "80/tcp  open     http\r\r")
        self.assertEqual(observations[1]["meta"]["verbatim_text"], "443/tcp open     https\r\r")

    def test_verbatim_validation_simulation(self):
        # This test ensures that if we have a file with \r\r\n
        # and we use our validator's load_raw_content (which strips \r)
        # then the verbatim_text (which we also strip \r from during comparison) matches.
        
        stdout = "PORT    STATE    SERVICE\r\r\n80/tcp  open     http\r\r\n"
        observations = self.adapter.parse("", "test.txt", stdout)
        obs = observations[0]
        
        verbatim_text = obs["meta"]["verbatim_text"]
        
        # Simulate validator normalization
        normalized_quote = verbatim_text.replace("\r", "")
        
        # Simulate validator loading raw file
        normalized_content = stdout.replace("\r", "")
        
        self.assertIn(normalized_quote, normalized_content)
        self.assertEqual(normalized_quote, "80/tcp  open     http")

if __name__ == "__main__":
    unittest.main()
