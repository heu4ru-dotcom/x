"""
ResearchBudgetController — Centralized budget enforcement for the
Autonomous Security Research Engine (Phase 11).

Provides a reservation protocol so experiments can pre-allocate budget
before execution, preventing over-commitment.  Integrates with the
global TrafficBudget via ExecutionContext.

Key capabilities:
  - Reserve / release / cancel budget slots
  - Auto-expire stale reservations
  - Auto-throttle and auto-pause based on consumption
  - Per-experiment and per-cycle caps
"""

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class BudgetReservation:
    reservation_id: str
    experiment_id: str
    reserved_requests: int
    reserved_at: str = ""
    expires_at: str = ""
    status: str = "active"   # active | released | cancelled | expired

    def __post_init__(self):
        now = datetime.now(timezone.utc)
        if not self.reserved_at:
            self.reserved_at = now.isoformat()
        if not self.expires_at:
            self.expires_at = (now + timedelta(seconds=60)).isoformat()


@dataclass
class BudgetSnapshot:
    total_research_budget: int
    total_used: int
    total_reserved: int
    available: int
    global_budget_remaining: int
    global_budget_percent_used: float


# ── Controller ─────────────────────────────────────────────────────────

class ResearchBudgetController:
    """Centralized budget enforcement with reservation protocol."""

    def __init__(self, ctx: Any, config: Dict[str, Any]):
        self._ctx = ctx
        cfg = config.get("budget", {})
        self._max_per_experiment: int = cfg.get("max_per_experiment", 20)
        self._max_per_cycle: int = cfg.get("max_per_cycle", 200)
        self._max_concurrent: int = cfg.get("max_concurrent_reservations", 3)
        self._reservation_timeout: int = cfg.get("reservation_timeout_seconds", 60)
        self._pause_at_global_pct: float = cfg.get("pause_at_global_percent", 75)
        self._throttle_at_pct: float = cfg.get("throttle_at_percent", 80)

        self._total_used: int = 0
        self._reservations: Dict[str, BudgetReservation] = {}

    # ── Reservation Protocol ───────────────────────────────────────────

    def reserve(self, experiment_id: str, requested: int) -> Optional[BudgetReservation]:
        """
        Pre-allocate budget for an experiment.

        Returns BudgetReservation on success, None if budget cannot be allocated.
        """
        self._expire_stale()

        # Cap per-experiment
        capped = min(requested, self._max_per_experiment)

        # Check cycle budget
        if not self.can_afford(capped):
            logger.warning("Budget denied for experiment %s: need %d, available %d",
                           experiment_id, capped, self._available())
            return None

        # Check concurrent limit
        active = [r for r in self._reservations.values() if r.status == "active"]
        if len(active) >= self._max_concurrent:
            logger.warning("Budget denied: max concurrent reservations (%d) reached", self._max_concurrent)
            return None

        now = datetime.now(timezone.utc)
        reservation = BudgetReservation(
            reservation_id=f"res-{uuid.uuid4().hex[:8]}",
            experiment_id=experiment_id,
            reserved_requests=capped,
            reserved_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=self._reservation_timeout)).isoformat(),
        )
        self._reservations[reservation.reservation_id] = reservation
        logger.info("Budget reserved: %s → %d requests for experiment %s",
                     reservation.reservation_id, capped, experiment_id)
        return reservation

    def release(self, reservation: BudgetReservation, actual_used: int):
        """Release a reservation, recording the actual requests consumed."""
        if reservation.reservation_id not in self._reservations:
            logger.warning("Unknown reservation: %s", reservation.reservation_id)
            return

        self._total_used += actual_used
        reservation.status = "released"
        self._reservations[reservation.reservation_id] = reservation

        # Also increment global budget
        budget = getattr(self._ctx, "budget", None)
        if budget:
            if hasattr(budget, "on_request"):
                budget.on_request(actual_used)
            elif hasattr(budget, "total_requests"):
                 # Direct access if method missing (failsafe)
                 budget.total_requests += actual_used

        logger.info("Budget released: %s — used %d / reserved %d",
                     reservation.reservation_id, actual_used, reservation.reserved_requests)

    def cancel_reservation(self, reservation: BudgetReservation):
        """Cancel a reservation without using any budget."""
        if reservation.reservation_id in self._reservations:
            reservation.status = "cancelled"
            self._reservations[reservation.reservation_id] = reservation
            logger.info("Budget cancelled: %s", reservation.reservation_id)

    # ── Query ──────────────────────────────────────────────────────────

    def can_afford(self, required_requests: int) -> bool:
        return self._available() >= required_requests

    def get_remaining_budget(self) -> BudgetSnapshot:
        budget = getattr(self._ctx, "budget", None)
        global_remaining = 0
        global_pct = 0.0
        if budget:
            max_req = getattr(budget, "max_requests", 0)
            used = getattr(budget, "total_requests", getattr(budget, "used", 0))
            global_remaining = max(0, max_req - used)
            global_pct = (used / max_req * 100) if max_req > 0 else 0.0

        return BudgetSnapshot(
            total_research_budget=self._max_per_cycle,
            total_used=self._total_used,
            total_reserved=self._total_reserved(),
            available=self._available(),
            global_budget_remaining=global_remaining,
            global_budget_percent_used=round(global_pct, 1),
        )

    def is_budget_exhausted(self) -> bool:
        return self._available() <= 0

    # ── Throttling ─────────────────────────────────────────────────────

    def get_rate_limit(self) -> float:
        """
        Returns a multiplier (0.0 – 1.0) for rate limiting.
        1.0 = full speed, 0.125 = throttled (max_rps / 8).
        """
        pct = (self._total_used / self._max_per_cycle * 100) if self._max_per_cycle > 0 else 0
        if pct >= self._throttle_at_pct:
            return 0.125  # heavy throttle
        if pct >= self._throttle_at_pct * 0.75:
            return 0.25   # light throttle
        return 1.0

    def should_pause(self) -> bool:
        """True if research should temporarily pause (global budget threshold hit)."""
        budget = getattr(self._ctx, "budget", None)
        if not budget:
            return False
        max_req = getattr(budget, "max_requests", 0)
        used = getattr(budget, "total_requests", getattr(budget, "used", 0))
        if max_req <= 0:
            return False
        pct = used / max_req * 100
        return pct >= self._pause_at_global_pct

    # ── Reporting ──────────────────────────────────────────────────────

    def get_budget_report(self) -> Dict[str, Any]:
        snap = self.get_remaining_budget()
        active = [r for r in self._reservations.values() if r.status == "active"]
        return {
            "total_budget": snap.total_research_budget,
            "used": snap.total_used,
            "reserved": snap.total_reserved,
            "available": snap.available,
            "active_reservations": len(active),
            "global_budget_remaining": snap.global_budget_remaining,
            "global_percent_used": snap.global_budget_percent_used,
            "rate_limit_multiplier": self.get_rate_limit(),
            "paused": self.should_pause(),
        }

    # ── Internal ───────────────────────────────────────────────────────

    def _available(self) -> int:
        return max(0, self._max_per_cycle - self._total_used - self._total_reserved())

    def _total_reserved(self) -> int:
        return sum(
            r.reserved_requests
            for r in self._reservations.values()
            if r.status == "active"
        )

    def _expire_stale(self):
        now = datetime.now(timezone.utc)
        for rid, r in list(self._reservations.items()):
            if r.status != "active":
                continue
            try:
                expires = datetime.fromisoformat(r.expires_at)
                if now > expires:
                    r.status = "expired"
                    logger.info("Reservation expired: %s (experiment %s)", rid, r.experiment_id)
            except (ValueError, TypeError):
                pass
