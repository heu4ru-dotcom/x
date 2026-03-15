"""
Tests for globally unique evidence pack naming.

Verifies:
1. Two scans in the same second generate different pack paths.
2. raw_outputs filenames remain unchanged (no parser breakage).
3. scan_id is present in manifest metadata.
4. Host sanitization handles special characters.
"""
import os
import sys
import json
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.evidence_collector import EvidenceCollector, _sanitize_host


class TestUniquePackNaming(unittest.TestCase):
    """Two scans in the same second MUST generate different pack paths."""

    def test_same_second_different_paths(self):
        c1 = EvidenceCollector(target="example.com", scan_id="aaaa1111")
        c2 = EvidenceCollector(target="example.com", scan_id="bbbb2222")
        self.assertNotEqual(c1.pack_path, c2.pack_path)
        self.assertNotEqual(c1.pack_name, c2.pack_name)
        # Both should exist on disk
        self.assertTrue(os.path.isdir(c1.pack_path))
        self.assertTrue(os.path.isdir(c2.pack_path))

    def test_auto_generated_scan_id_is_unique(self):
        c1 = EvidenceCollector(target="example.com")
        c2 = EvidenceCollector(target="example.com")
        self.assertNotEqual(c1.scan_id, c2.scan_id)
        self.assertNotEqual(c1.pack_path, c2.pack_path)


class TestPackNameFormat(unittest.TestCase):
    """Pack name follows the pattern: evidence_pack_{ts}__{host}__scan_{id}"""

    def test_pack_name_contains_host(self):
        c = EvidenceCollector(target="http://testhtml5.vulnweb.com", scan_id="abcd1234")
        self.assertIn("testhtml5.vulnweb.com", c.pack_name)

    def test_pack_name_contains_scan_id(self):
        c = EvidenceCollector(target="example.com", scan_id="deadbeef")
        self.assertIn("scan_deadbeef", c.pack_name)

    def test_pack_name_starts_with_evidence_pack(self):
        c = EvidenceCollector(target="example.com", scan_id="12345678")
        self.assertTrue(c.pack_name.startswith("evidence_pack_"))

    def test_scan_id_clamped_to_8_chars(self):
        c = EvidenceCollector(target="example.com", scan_id="abcdefghijklmnop")
        self.assertEqual(len(c.scan_id), 8)
        self.assertEqual(c.scan_id, "abcdefgh")


class TestHostSanitization(unittest.TestCase):
    """Hostname special characters must be replaced for filesystem safety."""

    def test_basic_host(self):
        self.assertEqual(_sanitize_host("example.com"), "example.com")

    def test_host_with_port(self):
        # The colon from "host:port" should be replaced
        self.assertEqual(_sanitize_host("example.com:8080"), "example.com_8080")

    def test_host_with_path_chars(self):
        self.assertNotIn("/", _sanitize_host("example.com/path"))
        self.assertNotIn("\\", _sanitize_host("example.com\\path"))

    def test_host_with_query_chars(self):
        self.assertNotIn("?", _sanitize_host("example.com?query"))
        self.assertNotIn("&", _sanitize_host("example.com&param"))

    def test_host_with_unsafe_naming_chars(self):
        # Session 84 fix: space, #, % are now unsafe
        self.assertNotIn(" ", _sanitize_host("example com"))
        self.assertNotIn("#", _sanitize_host("example#com"))
        self.assertNotIn("%", _sanitize_host("example%com"))
        self.assertEqual(_sanitize_host("Scan #15"), "Scan__15")

    def test_empty_host(self):
        self.assertEqual(_sanitize_host(""), "unknown")



class TestRawOutputsUnchanged(unittest.TestCase):
    """Internal raw_outputs filenames must remain unchanged to avoid parser breakage."""

    def test_raw_output_filenames_unchanged(self):
        c = EvidenceCollector(target="example.com", scan_id="test1234")

        # Simulate writing raw outputs
        evidence_log = [
            {"tool": "nmap", "iteration": 0, "stdout": "test output", "task_id": "t1"},
            {"tool": "curl", "iteration": 1, "stdout": "curl output", "custom_filename": "rt1_security_headers.txt", "task_id": "t2"},
        ]
        c.collect_raw_outputs(evidence_log)

        raw_dir = os.path.join(c.pack_path, "raw_outputs")
        files = os.listdir(raw_dir)
        self.assertIn("nmap_raw_it0.txt", files)
        self.assertIn("rt1_security_headers.txt", files)


class TestScanIdInManifest(unittest.TestCase):
    """scan_id must appear in manifest_it*.json metadata."""

    def test_manifest_contains_scan_id(self):
        c = EvidenceCollector(target="example.com", scan_id="manif123")

        evidence_log = [
            {"tool": "nmap", "iteration": 0, "stdout": "test", "task_id": "t1"},
        ]
        c.collect_raw_outputs(evidence_log)
        c.generate_manifest(evidence_log, iteration=0)

        manifest_path = os.path.join(c.pack_path, "raw_outputs", "manifest_it0.json")
        self.assertTrue(os.path.exists(manifest_path))

        with open(manifest_path, "r") as f:
            manifest = json.load(f)

        self.assertIn("scan_id", manifest)
        self.assertEqual(manifest["scan_id"], "manif123")


class TestScanIdInScanState(unittest.TestCase):
    """scan_id must be present in scan_state.json."""

    def test_scan_state_contains_scan_id(self):
        c = EvidenceCollector(target="example.com", scan_id="state123")
        state_path = os.path.join(c.pack_path, "scan_state.json")
        self.assertTrue(os.path.exists(state_path))

        with open(state_path, "r") as f:
            state = json.load(f)

        self.assertIn("scan_id", state)
        self.assertEqual(state["scan_id"], "state123")


if __name__ == "__main__":
    unittest.main(verbosity=2)
