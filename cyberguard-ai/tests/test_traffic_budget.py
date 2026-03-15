import unittest
import time
import os
import shutil
import tempfile
from core.traffic_budget import TrafficBudget

class TestTrafficBudget(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir)

    def test_rate_limiting(self):
        # 10 req/s -> 0.1s delay between requests
        budget = TrafficBudget(max_requests=10, rate_per_sec=10.0, burst=1)
        
        start = time.time()
        budget.sleep_if_needed() # First request (immediate)
        budget.on_response(200)
        
        budget.sleep_if_needed() # Second request (waits 0.1s)
        budget.on_response(200)
        duration = time.time() - start
        
        self.assertGreaterEqual(duration, 0.09) # Approx 0.1s

    def test_backoff_trigger(self):
        # Initial rate 10.0
        budget = TrafficBudget(max_requests=100, rate_per_sec=10.0, burst=5)
        
        # Inject general 5xx errors (>20% of window)
        for _ in range(10):
            budget.on_response(500)
            
        # Backoff should have triggered (rate decreases)
        self.assertLess(budget.current_rate, 10.0)
        self.assertGreater(budget.backoff_multiplier, 1.0)

    def test_max_requests_exhaustion(self):
        budget = TrafficBudget(max_requests=5, rate_per_sec=100.0, burst=5)
        
        for _ in range(5):
            self.assertTrue(budget.allow_request())
            budget.sleep_if_needed()
            budget.on_response(200)
            
        self.assertFalse(budget.allow_request())
        self.assertTrue(budget.is_exhausted)

    def test_dump_budget(self):
        budget = TrafficBudget(max_requests=10, rate_per_sec=1.0)
        budget.sleep_if_needed()
        budget.on_response(200)
        
        path = budget.dump_budget(self.tmp_dir)
        self.assertTrue(os.path.exists(path))
        self.assertIn("traffic.json", path)

if __name__ == '__main__':
    unittest.main()
