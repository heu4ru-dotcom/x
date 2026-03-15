"""
Integration test for specialized CyberGuard-AI agents.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.model_loader import ModelLoader
from core.latent_mas import LatentMAS
from agents import create_planner, create_scanner, create_critic, create_refiner, create_solver

def main():
    print("="*60)
    print("  CyberGuard-AI Specialized Agents Integration Test (v2)")
    print("="*60)
    
    try:
        # 1. Initialize Model Loader
        print("\n[Step 1] Initializing Model Loader...")
        loader = ModelLoader()
        # Use qwen2.5:7b as it's already verified to work
        success = loader.load("qwen2.5:7b", backend="ollama")
        if not success:
            print("Failed to load model. Ensure Ollama is running.")
            return

        # 2. Create Specialized Agents
        print("\n[Step 2] Creating Specialized Agents...")
        planner = create_planner(loader)
        scanner = create_scanner(loader)
        critic = create_critic(loader)
        refiner = create_refiner(loader)
        solver = create_solver(loader)
        
        print(f"Created agents: {planner.name}, {scanner.name}, {critic.name}, {refiner.name}, {solver.name}")

        # 3. Setup LatentMAS
        print("\n[Step 3] Setting up LatentMAS orchestrator...")
        mas = LatentMAS(loader, agents=[planner, scanner, critic, refiner, solver])

        # 4. Run Security Testing Scenario
        print("\n[Step 4] Running Security Testing Scenario...")
        target_task = "Analyze the web application at http://vulnerable-site.local for common vulnerabilities."
        
        # We'll run in sequential mode to see the flow of thoughts
        results = mas.run(target_task, mode="sequential")
        
        print("\n" + "="*60)
        print("  Workflow Results")
        print("="*60)
        
        for i, res in enumerate(results['responses']):
            print(f"\n[Agent {i+1}: {res['agent']} ({res['role']})]")
            # Print first 200 chars of response
            print(f"Response snippet: {res['response'][:300]}...")
            
        print("\n" + "="*60)
        print("  Final Report (Summary)")
        print("="*60)
        print(f"{results['final_answer'][:500]}...")
        print("\n" + "="*60)
        print("  Test Completed Successfully!")
        print("="*60)

    except Exception as e:
        print(f"\n[Error] Test failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
