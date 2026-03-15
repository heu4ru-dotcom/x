import sys
import os
import unittest

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core import gates

class TestAdaptiveGates(unittest.TestCase):
    
    def test_compute_surface_metrics_empty(self):
        metrics = gates.compute_surface_metrics([])
        self.assertEqual(metrics["ports"], 0)
        self.assertEqual(metrics["http_status"], 0)
    
    def test_compute_surface_metrics_full(self):
        obs = [
            {"type": "PORT_OPEN"},
            {"type": "HTTP_STATUS"},
            {"type": "TLS_CERT"},
            {"type": "PATH_DISCOVERED"},
            {"type": "PARAM_DISCOVERED"},
            {"type": "ROBOTS_RULE"}
        ]
        metrics = gates.compute_surface_metrics(obs)
        self.assertEqual(metrics["ports"], 1)
        self.assertEqual(metrics["http_status"], 1)
        self.assertEqual(metrics["tls_cert"], 1)
        self.assertEqual(metrics["discovery_markers"], 3)

    def test_gate_a_no_surface(self):
        metrics = {"ports": 0, "http_status": 0, "tls_cert": 0}
        decision = gates.gate_decision(1, metrics, {"ok": 0, "reject": 0})
        self.assertEqual(decision["action"], "STOP")
        self.assertEqual(decision["reason"], "NO_SURFACE_AFTER_RECON")

    def test_gate_a_with_surface(self):
        metrics = {"ports": 1, "http_status": 0, "tls_cert": 0}
        decision = gates.gate_decision(1, metrics, {"ok": 0, "reject": 0})
        self.assertEqual(decision["action"], "CONTINUE")

    def test_gate_b_no_discovery(self):
        # Iteration 2, 0 validated findings
        metrics = {"ports": 1, "http_status": 1, "tls_cert": 0}
        decision = gates.gate_decision(2, metrics, {"ok": 0, "reject": 0})
        self.assertEqual(decision["action"], "SKIP_EXPLOIT")
        self.assertEqual(decision["reason"], "NO_DISCOVERY_ARTIFACTS")

    def test_gate_b_with_discovery(self):
        # Iteration 2, 1 validated finding
        metrics = {"ports": 1, "http_status": 1, "tls_cert": 0}
        decision = gates.gate_decision(2, metrics, {"ok": 1, "reject": 0})
        self.assertEqual(decision["action"], "CONTINUE")

    def test_gate_c_high_rejection(self):
        # 5 total, 4 rejects (80% ratio), 1 ok (< 3)
        stats = {"ok": 1, "reject": 4}
        decision = gates.gate_decision(2, {}, stats)
        self.assertEqual(decision["action"], "STOP")
        self.assertEqual(decision["reason"], "HIGH_REJECTION_RATIO")

    def test_gate_c_low_rejection(self):
        # 5 total, 1 reject (20% ratio)
        stats = {"ok": 4, "reject": 1}
        decision = gates.gate_decision(2, {}, stats)
        self.assertEqual(decision["action"], "CONTINUE")

    def test_gate_c_high_rejection_but_high_ok(self):
        # 10 total, 7 rejects (70%), 3 ok (>= 3) -> CONTINUE (Reliable but noisy)
        # Actually our threshold is 0.7, so 7/10 is exactly the threshold.
        # But if ok >= 3, it should CONTINUE.
        stats = {"ok": 3, "reject": 7}
        decision = gates.gate_decision(2, {}, stats)
        self.assertEqual(decision["action"], "CONTINUE")

if __name__ == "__main__":
    unittest.main()
