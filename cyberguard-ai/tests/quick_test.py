"""
Simple test to verify Ollama and model loading
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.model_loader import ModelLoader
from core.latent_mas import LatentMAS, create_agent

print("="*50)
print("  CyberGuard-AI Quick Test with Ollama")
print("="*50)

try:
    # Test 1: Load model
    print("\n[Test 1] Loading Qwen 2.5 7B model...")
    loader = ModelLoader()
    success = loader.load("qwen2.5:7b", backend="ollama")
    
    if not success:
        print("ERROR: Could not load model. Is Ollama running?")
        print("Try running: ollama serve")
        sys.exit(1)
    
    print("SUCCESS: Model loaded!\n")
    
    # Test 2: Simple generation
    print("[Test 2] Testing text generation...")
    response = loader.generate("What is penetration testing?", max_tokens=100)
    print(f"Response: {response[:200]}...")
    print("SUCCESS: Generation works!\n")
    
    # Test 3: Create LatentMAS agents
    print("[Test 3] Creating LatentMAS agents...")
    planner = create_agent("Planner", "Security Testing Planner", loader)
    scanner = create_agent("Scanner", "Vulnerability Scanner", loader)
    solver = create_agent("Solver", "Solution Provider", loader)
    
    mas = LatentMAS(loader, agents=[planner, scanner, solver])
    print(f"Created {len(mas.agents)} agents")
    print("SUCCESS: LatentMAS framework ready!\n")
    
    # Test 4: Run sequential collaboration
    print("[Test 4] Testing sequential collaboration...")
    task = "Explain the main steps in a penetration test"
    results = mas.run(task, mode="sequential")
    
    print(f"\nFinal Answer: {results['final_answer'][:300]}...")
    print("\nSUCCESS: Sequential collaboration works!\n")
    
    print("="*50)
    print("  ALL TESTS PASSED!")
    print("  CyberGuard-AI core framework is ready!")
    print("="*50)
    
except Exception as e:
    print(f"\nERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
