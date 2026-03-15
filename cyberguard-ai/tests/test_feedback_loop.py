import os
import json
import logging
from typing import Dict, Any
from agents.critic import CriticAgent
from core.observations import create_observation, ObservationType
from core.latent_mas import WorkingMemory

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def test_feedback_injection(tmp_path):
    """ Test that CriticAgent injects structured feedback into the narrative. """
    
    pack_dir = str(tmp_path / "pack")
    raw_dir = os.path.join(pack_dir, "raw_outputs")
    os.makedirs(raw_dir, exist_ok=True)
    
    # 1. Create evidence with mismatch
    evidence_file = "test.txt"
    with open(os.path.join(raw_dir, evidence_file), "w") as f:
        f.write("Line 1: ACTUALLY VERSION 1.0\n")
        
    # 2. Create finding (claim) that claims VERSION 2.0
    finding = {
        "id": "f1",
        "title": "Vulnerable Version",
        "evidence_snippet": "VERSION 2.0",
        "tool": "test",
        "status": "suspected"
    }
    
    # 3. Create observation that should match the snippet but will fail verbatim check
    obs = create_observation(
        obs_type=ObservationType.PORT_OPEN,
        subject="test",
        key="version",
        value="VERSION 2.0",
        file_path=f"raw_outputs/{evidence_file}",
        line_start=1,
        line_end=1,
        quote="VERSION 2.0" # This mismatch with disk content "ACTUALLY VERSION 1.0"
    )
    
    # Save observations to disk for Critic to load
    with open(os.path.join(pack_dir, "observations.jsonl"), "a") as f:
        f.write(json.dumps(obs) + "\n")
        
    # 4. Mock ModelLoader
    class MockModelLoader:
        def __init__(self):
             self.config = type('obj', (object,), {'model': type('obj', (object,), {'max_tokens': 100})})
    
    critic = CriticAgent(model_loader=MockModelLoader())
    
    # 5. Run Critic on the finding
    memory = WorkingMemory(
        kv_caches=[],
        input_context="evidence text",
        narrative="scanner output",
        structured_findings=[finding],
        latent_steps=0,
        pack_path=pack_dir,
        manifest_path=os.path.join(pack_dir, "manifest.json")
    )
    
    narrative = critic.generate_latent_thoughts("Evaluate findings", memory)
    
    # 6. Assertions
    assert "[STRUCTURED_REJECTION_FEEDBACK]" in narrative
    assert "CODE: VERBATIM_MISMATCH" in narrative
    assert "[[DATA_ONLY:" in narrative
    assert "ACTUALLY VERSION 1.0" in narrative
    
    print("SUCCESS: test_feedback_injection passed (Loop Closed)")

if __name__ == "__main__":
    import sys
    from pathlib import Path
    tmp = Path("./tmp_test_feedback")
    if tmp.exists():
        import shutil
        shutil.rmtree(tmp)
    tmp.mkdir()
    try:
        test_feedback_injection(tmp)
    finally:
        pass
