import sys
import os

# Mock core modules if needed or just import since it's local
sys.path.append(os.getcwd())
from core.gates import compute_surface_metrics, gate_decision

def test_gate_with_headers():
    # 1. Observations with ONLY HTTP headers (no ports, no status)
    observations = [
        {"observation_type": "HTTP_HEADER", "key": "Server", "value": "Apache"},
        {"observation_type": "HTTP_HEADER", "key": "X-Powered-By", "value": "PHP/7.4"}
    ]
    
    metrics = compute_surface_metrics(observations)
    print(f"Metrics: {metrics}")
    
    # Requirement: http_headers should be counted
    assert metrics["http_headers"] >= 1
    
    # Requirement: NO_SURFACE_AFTER_RECON should NOT trigger if headers are present
    decision = gate_decision(1, metrics, {"ok": 0, "reject": 0})
    print(f"Decision: {decision}")
    
    assert decision["action"] == "CONTINUE"
    print("SUCCESS: Gate correctly identified HTTP headers as actionable surface.")

if __name__ == "__main__":
    try:
        test_gate_with_headers()
    except Exception as e:
        print(f"FAILURE: {e}")
        sys.exit(1)
