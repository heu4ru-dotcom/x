import os
import sys
import logging
import json

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.model_loader import ModelLoader
from core.latent_mas import LatentMAS
from agents import create_scanner, create_critic, create_refiner, create_solver

# Configure logging to console only for test
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger("GatingTest")

def run_gating_test():
    logger.info("Starting Gating Test (Negative Case)...")
    
    # 1. Init Model
    loader = ModelLoader()
    if not loader.load("qwen2.5:7b", backend="ollama"):
        logger.error("Failed to load model.")
        return
    
    # 2. Setup Gated Agents
    scanner = create_scanner(loader)
    critic = create_critic(loader)
    refiner = create_refiner(loader)
    solver = create_solver(loader)
    
    pipeline = LatentMAS(loader, [scanner, critic, refiner, solver])
    
    # 3. Simulate EMPTY evidence (sabotage)
    garbage_evidence = "[TOOL OUTPUT]\nNmap scan failed: Host unreachable.\n[/TOOL OUTPUT]"
    
    task = "Verify vulnerabilities on nonexistent.local"
    logger.info("Running pipeline with FAILED evidence context...")
    
    results = pipeline.sequential_collaboration(task, initial_context=garbage_evidence)
    
    final_report = results[-1]['response']
    
    print("\n" + "="*60)
    print("GATING TEST RESULTS")
    print("="*60)
    print(f"Final Report Length: {len(final_report)} characters")
    
    # Verify rejection
    if "No significant technical vulnerabilities were verified" in final_report:
        print("SUCCESS: Gating mechanism REJECTED unverified findings.")
    else:
        print("FAILURE: System potentially hallucinated findings without evidence.")
        print("Final Report Content:")
        print(final_report)
    
    print("="*60 + "\n")

if __name__ == "__main__":
    run_gating_test()
