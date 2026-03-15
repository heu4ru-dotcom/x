"""
Traffic Budget Controller for CyberGuard-AI.
Enforces request limits, rate limiting, and exponential backoff.
"""
import time
import json
import os
import logging
from collections import deque
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

class TrafficBudget:
    """
    Manages HTTP traffic budget, rate limiting, and backoff policy.
    """
    def __init__(
        self, 
        max_requests: int = 500, 
        rate_per_sec: float = 2.0, 
        burst: int = 5
    ):
        self.max_requests = max_requests
        self.initial_rate = rate_per_sec
        self.current_rate = rate_per_sec
        self.burst = burst
        
        # Counters
        self.total_requests = 0
        self.total_errors = 0
        self.status_counts: Dict[int, int] = {}
        
        # Rate Limiting (Token Bucket)
        self.tokens = float(burst)
        self.last_refill = time.time()
        
        # Backoff & Reliability
        self.window_size = 50
        self.recent_statuses = deque(maxlen=self.window_size)
        self.backoff_multiplier = 1.0
        self.max_backoff_multiplier = 20.0 # 10s ceiling if initial rate is 2.0 (0.5s delay)
        
        self.is_exhausted = False
        
    @property
    def used(self) -> int:
        """Read-only backward-compatibility alias for total_requests."""
        return self.total_requests

    def on_request(self, amount: int = 1) -> None:
        """Explicitly increment the request counter."""
        self.total_requests += amount

    def allow_request(self) -> bool:
        """Checks if we are within the total request budget."""
        if self.total_requests >= self.max_requests:
            if not self.is_exhausted:
                logger.warning(f"Traffic Budget Exhausted: {self.total_requests} requests reached.")
                self.is_exhausted = True
            return False
        return True

    def sleep_if_needed(self) -> None:
        """Enforces rate limiting with backoff adjustment."""
        now = time.time()
        # Refill tokens
        elapsed = now - self.last_refill
        refill_amount = elapsed * self.current_rate
        self.tokens = min(float(self.burst), self.tokens + refill_amount)
        self.last_refill = now
        
        # If no tokens, sleep until one is available
        if self.tokens < 1.0:
            wait_time = (1.0 - self.tokens) / self.current_rate
            if wait_time > 0:
                time.sleep(wait_time)
                # Re-refill after sleep
                self.tokens = 1.0
                self.last_refill = time.time()
        
        self.tokens -= 1.0
        self.on_request(1)

    def on_response(self, status_code: int) -> None:
        """Updates statistics and triggers backoff if needed."""
        self.status_counts[status_code] = self.status_counts.get(status_code, 0) + 1
        self.recent_statuses.append(status_code)
        
        if status_code >= 400:
            self.total_errors += 1
            
        self._evaluate_backoff()

    def _evaluate_backoff(self) -> None:
        """
        Analyzes recent window to adjust backoff_multiplier.
        429/503 have primary weight. 5xx have secondary weight.
        """
        if len(self.recent_statuses) < 5:
            return
            
        # Count critical errors in window
        c429 = self.recent_statuses.count(429)
        c503 = self.recent_statuses.count(503)
        c5xx = sum(1 for s in self.recent_statuses if 500 <= s <= 599 and s != 503)
        
        # Severity score
        # Trigger backoff if > 10% are 429/503 or > 20% are general 5xx
        threshold_met = False
        if (c429 + c503) / len(self.recent_statuses) >= 0.10:
            threshold_met = True
        elif c5xx / len(self.recent_statuses) >= 0.20:
            threshold_met = True
            
        if threshold_met:
            # Increase backoff (decrease rate)
            old_rate = self.current_rate
            self.backoff_multiplier = min(self.max_backoff_multiplier, self.backoff_multiplier * 1.5)
            self.current_rate = self.initial_rate / self.backoff_multiplier
            if old_rate != self.current_rate:
                logger.info(f"Traffic Budget BACKOFF: Rate reduced to {self.current_rate:.2f} req/s")
        else:
            # Gradual recovery
            if self.backoff_multiplier > 1.0:
                self.backoff_multiplier = max(1.0, self.backoff_multiplier * 0.8)
                self.current_rate = self.initial_rate / self.backoff_multiplier
                if self.backoff_multiplier == 1.0:
                    logger.info("Traffic Budget RECOVERY: Rate restored to normal.")

    def should_downgrade(self) -> bool:
        """Returns True if we are in a heavy backoff state."""
        return self.backoff_multiplier >= 5.0

    def dump_budget(self, pack_dir: str) -> str:
        """Saves traffic.json snapshot to the evidence pack."""
        data = {
            "total_requests": self.total_requests,
            "max_requests": self.max_requests,
            "total_errors": self.total_errors,
            "status_counts": self.status_counts,
            "exhausted": self.is_exhausted,
            "current_rate": self.current_rate,
            "backoff_multiplier": self.backoff_multiplier,
            "timestamp": time.time()
        }
        path = os.path.join(pack_dir, "traffic.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
        return path
