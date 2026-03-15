import os
import sys
import unittest
import json
from typing import Dict, Any, List

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agents.scanner import create_scanner
from agents.critic import create_critic
from agents.refiner import create_refiner
from core.model_loader import ModelLoader
from core.latent_mas import WorkingMemory

class TestRT3Routing(unittest.TestCase):
    def setUp(self):
        self.model_loader = ModelLoader()
        self.scanner = create_scanner(self.model_loader)
        self.critic = create_critic(self.model_loader)
        self.refiner = create_refiner(self.model_loader)
        self.pack_path = "tests/mock_pack_routing"
        os.makedirs(os.path.join(self.pack_path, "raw_outputs"), exist_ok=True)
        self.filename = "raw_outputs/rt3_test.txt"
        self.full_path = os.path.join(self.pack_path, self.filename)

    def tearDown(self):
        import shutil
        if os.path.exists(self.pack_path):
            shutil.rmtree(self.pack_path)

    def _write_evidence(self, content):
        with open(self.full_path, "w") as f:
            f.write(content)

    def test_e2e_rt3_routing(self):
        """Tests full routing path: Scanner (Extract+Gate) -> Critic (Ground) -> Refiner (Persist)."""
        raw_output = """
[RAW_FILE name=rt3_test.txt tool=attack_engine sha256=mock_hash]
[ATTACK_ENGINE_EVIDENCE]
endpoint: /login
parameter: user
probe_type: sqli
verdict_candidate: LIKELY
response_diff_summary: status_changed 200->500; length_delta=100; reflection_same=no
[/ATTACK_ENGINE_EVIDENCE]

[ATTACK_ENGINE_EVIDENCE]
endpoint: /search
parameter: q
probe_type: xss
verdict_candidate: INCONCLUSIVE
response_diff_summary: status_same=200; length_delta=25; reflection_same=no
[/ATTACK_ENGINE_EVIDENCE]

[ATTACK_ENGINE_EVIDENCE]
endpoint: /drop
parameter: x
probe_type: sqli
verdict_candidate: SAFE
response_diff_summary: not_available
[/ATTACK_ENGINE_EVIDENCE]
[/RAW_FILE]
"""
        self._write_evidence(raw_output)

        # 1. Scanner Extraction (Ingestion)
        obs = self.scanner.extract_observations(
            tool="attack_engine",
            stdout=raw_output,
            iteration=1,
            task_id="rt3_test",
            file_path=self.filename
        )
        
        # Verify Observations: Should have 2 (one for LIKELY, one for INCONCLUSIVE). Drop should be skipped.
        self.assertEqual(len(obs), 2, "Should only extract 2 observations (promote/retain).")
        self.assertTrue(any(o["meta"]["promotion_gate"] == "promote_candidate" for o in obs))
        self.assertTrue(any(o["meta"]["promotion_gate"] == "retain_signal" for o in obs))

        # Save observations to mock observations.jsonl for Critic
        with open(os.path.join(self.pack_path, "observations.jsonl"), "w") as f:
            for o in obs:
                f.write(json.dumps(o) + "\n")

        # 2. Scanner analyze_findings (Reasoning phase)
        scan_result = self.scanner.analyze_findings(raw_output, iteration=1, pack_path=self.pack_path, manifest_path="mock.json")
        claims = scan_result["claims"]
        
        self.assertEqual(len(claims), 2, "Scanner should have promoted 2 claims.")
        
        # 3. Critic Validation
        wm_scanner = WorkingMemory(
            kv_caches=[],
            input_context=raw_output,
            narrative="Scanner results",
            structured_findings=claims,
            latent_steps=0,
            pack_path=self.pack_path
        )
        
        # We call generate_latent_thoughts which internaly updates working_memory
        self.critic.generate_latent_thoughts("Analyze findings", wm_scanner)
        critic_claims = self.critic.working_memory.structured_findings
        
        self.assertEqual(len(critic_claims), 2)
        for c in critic_claims:
            # RT3 signals matching should result in high grounding score, avoiding soft rejection
            self.assertNotEqual(c.get("status"), "soft_rejected", f"Claim {c.get('title')} was soft rejected.")

        # 4. Refiner Persistence
        self.refiner.generate_latent_thoughts("Refine findings", self.critic.working_memory)
        final_claims = self.refiner.working_memory.structured_findings
        
        self.assertEqual(len(final_claims), 2)
        
        user_claim = next(c for c in final_claims if "user" in c["title"])
        self.assertEqual(user_claim["promotion_gate"], "promote_candidate")
        self.assertEqual(user_claim["candidate_state"], "candidate")
        
        q_claim = next(c for c in final_claims if "q" in c["title"])
        self.assertEqual(q_claim["promotion_gate"], "retain_signal")
        self.assertEqual(q_claim["candidate_state"], "weak_signal")

if __name__ == "__main__":
    unittest.main()
