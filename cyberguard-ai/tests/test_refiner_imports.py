import os
import sys
import unittest
from unittest.mock import MagicMock

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

class TestRefinerImports(unittest.TestCase):
    def test_refiner_initialization(self):
        """Verify RefinerAgent can be imported and initialized."""
        from agents.refiner import RefinerAgent, create_refiner
        mock_loader = MagicMock()
        refiner = create_refiner(mock_loader)
        self.assertIsInstance(refiner, RefinerAgent)
        self.assertEqual(refiner.name, "Refiner")

    def test_refiner_thought_generation(self):
        """Verify refiner thoughts can be generated without re NameError."""
        from agents.refiner import RefinerAgent
        from core.latent_mas import WorkingMemory
        
        mock_loader = MagicMock()
        refiner = RefinerAgent(mock_loader)
        
        # Mock memory with evidence that would trigger re.split
        memory = WorkingMemory(
            kv_caches=[],
            input_context="[TOOL OUTPUT] nmap results showing port 80 is open\n[TOOL OUTPUT] curl results...",
            narrative="Previous thoughts",
            structured_findings=[{"title": "Open Port", "evidence_snippet": "port 80"}],
            latent_steps=40
        )
        
        # This calls re.split and re.search internally
        try:
            thoughts = refiner.generate_latent_thoughts("Refine this", memory)
            self.assertIn("100% Verbatim Match", thoughts)
        except NameError as e:
            self.fail(f"RefinerAgent raised NameError: {e}")
        except Exception as e:
            self.fail(f"RefinerAgent raised unexpected exception: {e}")

if __name__ == "__main__":
    unittest.main()
