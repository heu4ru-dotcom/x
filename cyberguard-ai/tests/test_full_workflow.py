"""
Full End-to-End Workflow Test for CyberGuard-AI.
Testing: Planner -> Scanner (Docker Nmap) -> Critic -> Solver
"""

import sys
import io
from pathlib import Path

# Ensure UTF-8 output even on Windows console
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.model_loader import ModelLoader
from core.latent_mas import LatentMAS
from agents import create_planner, create_scanner, create_critic, create_solver

def main():
    print("="*60)
    print("  CyberGuard-AI Full End-to-End Workflow Test")
    print("  Target: scanme.nmap.org")
    print("="*60)
    
    try:
        # 1. Initialize Model Loader
        print("\n[Step 1] Initializing Model Loader (Ollama)...")
        loader = ModelLoader()
        if not loader.load("qwen2.5:7b", backend="ollama"):
            print("Failed to load model.")
            return

        # 2. Create Agents
        print("\n[Step 2] Creating Specialized Agents...")
        planner = create_planner(loader)
        scanner = create_scanner(loader)
        critic = create_critic(loader)
        solver = create_solver(loader)

        # 3. Setup LatentMAS
        mas = LatentMAS(loader, agents=[planner, scanner, critic, solver])

        # 4. Run Task
        target_task = "Perform a security assessment of scanme.nmap.org. Identify open ports and services."
        
        print("\n[Step 3] Running Sequential Collaboration...")
        print("Starting the chain. This involves live tool execution in Docker.")
        results = mas.run(target_task, mode="sequential")
        
        print("\n" + "="*60)
        print("  Workflow Execution Details")
        print("="*60)
        
        for i, res in enumerate(results['responses']):
            print(f"\n>>> Agent {i+1}: {res['agent']} ({res['role']})")
            # Print a bit more of the scanner's output to see the tool results
            if res['agent'] == "Scanner":
                print(f"Response: {res['response']}")
            else:
                print(f"Response snippet: {res['response'][:400]}...")
            
        print("\n" + "="*60)
        print("  Final Security Report")
        print("="*60)
        print(results['final_answer'])
        print("\n" + "="*60)
        print("  E2E Test Completed Successfully!")
        print("="*60)

    except Exception as e:
        print(f"\n[Error] Workflow failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
