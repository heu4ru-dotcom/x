import asyncio
import sys
import os
import logging

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.scan_engine import ScanEngine

async def test_v2_init_fast():
    print("[TEST] Starting ScanEngine v2 Fast Initialization Test...")
    
    # Configure minimal logging to stdout
    logging.basicConfig(level=logging.INFO, stream=sys.stdout)
    
    # Use llama3.2:3b which is much smaller
    engine = ScanEngine(target="http://localhost:1", model="llama3.2:3b")
    
    print("[1/2] Running engine.run()...")
    try:
        # This will fail during RT0 but that's fine
        result = await engine.run()
        print(f"[2/2] Scan finished with status: {result.get('status')}")
        
        # Check if it got past graph init
        if engine.ctx.attack_graph and engine.ctx.attack_graph.get_hosts():
            print("\n[SUCCESS] ScanEngine initialized AttackSurfaceGraph and registered host successfully.")
        else:
            print("\n[FAILURE] AttackSurfaceGraph not initialized or host not registered.")
            sys.exit(1)
            
    except Exception as e:
        print(f"\n[INFO] Scan stopped with expected error after init: {e}")
        if engine.ctx.attack_graph and engine.ctx.attack_graph.get_hosts():
             print("[SUCCESS] Graph was successfully initialized before failure.")
        else:
             print("[FAILURE] Engine failed before graph initialization.")
             sys.exit(1)

if __name__ == "__main__":
    asyncio.run(test_v2_init_fast())
