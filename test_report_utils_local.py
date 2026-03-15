import os
import json
import logging
import unittest
import sys

# Add the project directory to sys.path so we can import from ui
sys.path.append(os.path.join(os.getcwd(), "cyberguard-ai"))

from ui.reporting.report_builder import ReportBuilder

class TestReportBuilderLoadJson(unittest.TestCase):
    def setUp(self):
        self.builder = ReportBuilder("fake_pack")
        # Silence logger for clean test output
        logging.getLogger("ui.reporting.report_builder").setLevel(logging.CRITICAL)

    def test_load_json_missing_file(self):
        result = self.builder._load_json("non_existent.json")
        self.assertEqual(result, {})

    def test_load_json_valid_dict(self):
        path = "valid_dict.json"
        with open(path, "w") as f:
            json.dump({"key": "value"}, f)
        result = self.builder._load_json(path)
        self.assertEqual(result, {"key": "value"})
        os.remove(path)

    def test_load_json_valid_list(self):
        path = "valid_list.json"
        with open(path, "w") as f:
            json.dump([1, 2, 3], f)
        result = self.builder._load_json(path)
        self.assertEqual(result, {"items": [1, 2, 3]})
        os.remove(path)

    def test_load_json_invalid_type(self):
        path = "invalid_type.json"
        with open(path, "w") as f:
            f.write("\"just a string\"")
        result = self.builder._load_json(path)
        self.assertEqual(result, {})
        os.remove(path)

    def test_load_json_corrupt(self):
        path = "corrupt.json"
        with open(path, "w") as f:
            f.write("{corrupt: json}")
        result = self.builder._load_json(path)
        self.assertEqual(result, {})
        os.remove(path)

if __name__ == "__main__":
    unittest.main()
