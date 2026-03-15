import os
import sys
import unittest
from unittest.mock import MagicMock

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

class TestPlannerPromptKeyError(unittest.TestCase):
    def test_planner_no_keyerror_with_json_braces(self):
        """Verify PlannerAgent.generate_prompt is safe against literal JSON braces."""
        from agents.planner import PlannerAgent
        
        mock_loader = MagicMock()
        planner = PlannerAgent(mock_loader)
        
        # Test case: kb_context that might look like a format string + literal JSON in template
        kb_context = "{ \"kb_key\": \"some_val\" }" 
        task = "Analyze target for open ports"
        
        try:
            prompt = planner.generate_prompt(task, None)
            
            # Check for key markers in prompt
            self.assertIn("PRODUCTION_HARDENED", prompt)
            self.assertIn("GENERIC_POLICY", prompt)
            # The placeholder replacement should have happened
            self.assertIn("No relevant knowledge base hits.", prompt) 
            
        except KeyError as e:
            self.fail(f"PlannerAgent.generate_prompt raised KeyError: {e}. "
                      f"This likely means a literal block with {{}} was treated as a format placeholder.")
        except Exception as e:
            self.fail(f"PlannerAgent.generate_prompt raised unexpected exception: {e}")

if __name__ == "__main__":
    unittest.main()
