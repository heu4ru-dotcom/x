import asyncio
import sys
import os
import logging

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.scan_engine import ScanEngine

async def test_v2_init():
    print("[TEST] Starting ScanEngine v2 Initialization Test...")
    
    # Configure minimal logging to stdout
    logging.basicConfig(level=logging.INFO, stream=sys.stdout)
    
    # Use a target that will likely fail later but should pass init
    # We want to see it get past _init_subsystems
    engine = ScanEngine(target="http://localhost:1", model="llama3.3:70b")
    
    print("[1/2] Running engine.run()...")
    # This will likely fail during RT0 discovery or tool init, but that's fine
    # as long as it doesn't raise a TypeError at the start.
    try:
        # We wrap in a task to allow time-out if it hangs, though it shouldn't
        result = await engine.run()
        print(f"[2/2] Scan finished with status: {result.get('status')}")
        print(f"      Exit Code: {result.get('exit_code')}")
        
        # Check if it got past graph init
        if engine.ctx.attack_graph and engine.ctx.attack_graph.get_hosts():
            print("\n[SUCCESS] ScanEngine initialized AttackSurfaceGraph and registered host successfully.")
        else:
            print("\n[FAILURE] AttackSurfaceGraph not initialized or host not registered.")
            sys.exit(1)
            
    except TypeError as e:
        if "HostNode.__init__() missing" in str(e):
             print(f"\n[FAILURE] CRITICAL: HostNode constructor mismatch still present: {e}")
        else:
             print(f"\n[FAILURE] TypeError during init: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n[INFO] Scan stopped with expected error after init: {e}")
        # If it failed with a normal error (like connection refused), it still proved init worked
        if engine.ctx.attack_graph and engine.ctx.attack_graph.get_hosts():
             print("[SUCCESS] Graph was successfully initialized before failure.")
        else:
             print("[FAILURE] Engine failed before graph initialization.")
             sys.exit(1)

if __name__ == "__main__":
    asyncio.run(test_v2_init())
