"""
Planner Format Safety Tests — validates robust JSON extraction, self-repair
retry, deterministic baseline plan fallback, and markdown fence stripping.
"""
import os
import sys
import json
import unittest
from unittest.mock import MagicMock, call

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agents.planner import _extract_json_block, _DETERMINISTIC_BASELINE_PLAN, PlannerAgent


class TestExtractJsonBlock(unittest.TestCase):
    """Unit tests for the robust _extract_json_block helper."""

    def test_clean_json(self):
        text = '{"next_actions": [{"tool": "nmap"}], "stop_conditions": [], "reasons": []}'
        result = _extract_json_block(text)
        self.assertIsNotNone(result)
        self.assertIn("next_actions", result)

    def test_json_in_markdown_fences(self):
        text = """Here is my plan:
```json
{"next_actions": [{"tool": "nmap"}], "stop_conditions": [], "reasons": ["recon"]}
```
That should work."""
        result = _extract_json_block(text)
        self.assertIsNotNone(result)
        self.assertEqual(result["reasons"], ["recon"])

    def test_json_with_prose_preamble(self):
        text = """I think the best plan is:
{"next_actions": [{"tool": "curl"}], "stop_conditions": ["done"], "reasons": ["test"]}
Let me know if that works."""
        result = _extract_json_block(text)
        self.assertIsNotNone(result)
        self.assertEqual(result["next_actions"][0]["tool"], "curl")

    def test_multiple_json_blocks_prefers_next_actions(self):
        text = """{"metadata": {"version": 1}}
{"next_actions": [{"tool": "nmap"}], "stop_conditions": [], "reasons": []}"""
        result = _extract_json_block(text)
        self.assertIsNotNone(result)
        self.assertIn("next_actions", result)

    def test_invalid_json_returns_none(self):
        text = "This is just plain text with no JSON at all."
        result = _extract_json_block(text)
        self.assertIsNone(result)

    def test_truncated_json_returns_none(self):
        text = '{"next_actions": [{"tool": "nmap"'
        result = _extract_json_block(text)
        self.assertIsNone(result)

    def test_empty_input(self):
        self.assertIsNone(_extract_json_block(""))
        self.assertIsNone(_extract_json_block(None))

    def test_nested_json(self):
        text = '{"next_actions": [{"tool": "nmap", "args": "-sV {target}"}], "stop_conditions": [], "reasons": ["scan"]}'
        result = _extract_json_block(text)
        self.assertIsNotNone(result)
        self.assertEqual(result["next_actions"][0]["args"], "-sV {target}")

    def test_json_with_mixed_fences(self):
        text = """```
{"next_actions": [], "stop_conditions": [], "reasons": ["empty"]}
```"""
        result = _extract_json_block(text)
        self.assertIsNotNone(result)
        self.assertEqual(result["reasons"], ["empty"])


class TestPlannerSelfRepairRetry(unittest.TestCase):
    """Tests that PlannerAgent retries on invalid JSON and falls back to baseline."""

    def test_valid_json_no_retry(self):
        mock_loader = MagicMock()
        mock_loader.generate.return_value = '{"next_actions": [{"tool": "nmap"}], "stop_conditions": [], "reasons": []}'
        planner = PlannerAgent(mock_loader)
        result = planner.generate_latent_thoughts("scan target", iteration=0)
        parsed = json.loads(result)
        self.assertIn("next_actions", parsed)
        # Should only call generate once (no retry needed)
        self.assertEqual(mock_loader.generate.call_count, 1)

    def test_invalid_then_valid_json_retries_once(self):
        mock_loader = MagicMock()
        mock_loader.generate.side_effect = [
            "I cannot generate valid JSON right now",
            '{"next_actions": [{"tool": "curl"}], "stop_conditions": [], "reasons": ["retry worked"]}'
        ]
        planner = PlannerAgent(mock_loader)
        result = planner.generate_latent_thoughts("scan target", iteration=0)
        parsed = json.loads(result)
        self.assertEqual(parsed["reasons"], ["retry worked"])
        self.assertEqual(mock_loader.generate.call_count, 2)

    def test_double_failure_returns_baseline(self):
        mock_loader = MagicMock()
        mock_loader.generate.return_value = "completely invalid output with no JSON"
        planner = PlannerAgent(mock_loader)
        result = planner.generate_latent_thoughts("scan target", iteration=0)
        parsed = json.loads(result)
        # Should fall back to deterministic baseline
        self.assertIn("next_actions", parsed)
        self.assertTrue(any("baseline" in r.lower() for r in parsed.get("reasons", [])))
        self.assertEqual(mock_loader.generate.call_count, 2)

    def test_markdown_fenced_json_no_retry_needed(self):
        mock_loader = MagicMock()
        mock_loader.generate.return_value = '```json\n{"next_actions": [{"tool": "nmap"}], "stop_conditions": [], "reasons": ["fenced"]}\n```'
        planner = PlannerAgent(mock_loader)
        result = planner.generate_latent_thoughts("scan target", iteration=0)
        parsed = json.loads(result)
        self.assertEqual(parsed["reasons"], ["fenced"])
        self.assertEqual(mock_loader.generate.call_count, 1)


class TestDeterministicBaselinePlan(unittest.TestCase):
    """Ensures the baseline plan is well-formed and fail-closed."""

    def test_baseline_has_required_keys(self):
        for key in ["next_actions", "stop_conditions", "reasons"]:
            self.assertIn(key, _DETERMINISTIC_BASELINE_PLAN)

    def test_baseline_has_at_least_one_action(self):
        self.assertGreater(len(_DETERMINISTIC_BASELINE_PLAN["next_actions"]), 0)

    def test_baseline_is_serializable(self):
        s = json.dumps(_DETERMINISTIC_BASELINE_PLAN)
        parsed = json.loads(s)
        self.assertEqual(parsed, _DETERMINISTIC_BASELINE_PLAN)


class TestPlannerPromptNoCodeFences(unittest.TestCase):
    """Verify the system prompt forbids markdown fences."""

    def test_prompt_contains_no_fence_instruction(self):
        mock_loader = MagicMock()
        planner = PlannerAgent(mock_loader)
        prompt = planner.generate_prompt("test task", None)
        self.assertIn("Do NOT include markdown fences", prompt)
        self.assertIn("PRODUCTION_HARDENED", prompt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
