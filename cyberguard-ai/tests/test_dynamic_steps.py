import unittest
from core.dynamic_steps import compute_complexity, DEFAULT_STEPS, MIN_STEPS, MAX_STEPS

class TestDynamicSteps(unittest.TestCase):
    def test_discovery_scaling(self):
        # High base: "fuzz exploit" (score 0.8), high findings
        class MockMemory:
            def __init__(self, text):
                self.input_context = text
        mem = MockMemory("=== VERIFIED ===\n" + "- find\n"*10 + "=== END VERIFIED ===")
        # Base with 0 discovery
        res = compute_complexity("fuzz exploit", memory=mem, discovery_url_count=0)
        base_steps = res.steps
        
        # Increased discovery (50)
        res_high = compute_complexity("fuzz exploit", memory=mem, discovery_url_count=50)
        self.assertGreater(res_high.steps, base_steps)
        
    def test_discovery_clamp(self):
        # 200 URLs should trigger EXCESSIVE_DISCOVERY_CLAMP
        res = compute_complexity("scan", discovery_url_count=200)
        self.assertLessEqual(res.steps, 40)
        self.assertIn("EXCESSIVE_DISCOVERY_CLAMP", res.reasons)

    def test_validator_penalty(self):
        # Setup high score scenario
        class MockMemory:
            def __init__(self, text):
                self.input_context = text
        mem = MockMemory("=== VERIFIED ===\n" + "- find\n"*10 + "=== END VERIFIED ===")

        res_no_penalty = compute_complexity("fuzz exploit", memory=mem, discovery_url_count=50)
        res_penalty = compute_complexity("fuzz exploit", memory=mem, discovery_url_count=50, validator_reject_count=5)
        
        self.assertLess(res_penalty.score, res_no_penalty.score)
        self.assertLess(res_penalty.steps, res_no_penalty.steps)

    def test_tool_count_bonus(self):
        class MockMemory:
            def __init__(self, text):
                self.input_context = text
        mem = MockMemory("=== VERIFIED ===\n" + "- find\n"*10 + "=== END VERIFIED ===")
        
        res_few = compute_complexity("fuzz exploit", memory=mem, tool_count_executed=1)
        res_many = compute_complexity("fuzz exploit", memory=mem, tool_count_executed=10)
        self.assertGreater(res_many.steps, res_few.steps)

    def test_rate_limiting(self):
        # Mocking memory for findings
        class MockMemory:
            def __init__(self, text):
                self.input_context = text
        
        # 9 verified findings (vf_score ~0.557) + 200k chars (ev_score ~0.8) + 10 tools (tc_score 1.0)
        # Total score: 0.2 + 0.12 + 0.167 + 0.1 = ~0.587 (steps ~41)
        mem = MockMemory("=== VERIFIED ===\n" + "- finding\n"*9 + "=== END VERIFIED ===\n" + "x"*200000)
        res = compute_complexity("fuzz exploit bypass", memory=mem, prev_steps=20, tool_count_executed=10)
        
        # Raw steps would be ~41, clamped to 20 + 20 = 40
        self.assertEqual(res.steps, 40)
        self.assertIn("rate_limited_from=20", res.reasons)




if __name__ == "__main__":
    unittest.main()
