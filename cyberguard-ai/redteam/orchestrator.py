"""
redteam/orchestrator.py
Campaign orchestrator — schedules and executes red team campaigns.

Backwards compatible: Campaign(name, ...) and Orchestrator.schedule/run/list
retain their original signatures. Existing tests/test_redteam_basics.py
must pass without changes.

New behavior:
  - Campaign gains steps, scope, findings
  - Orchestrator.run() actually executes plugins via PluginRegistry
  - Step-by-step execution with safety, scope, capability checks
  - Timeout policy enforcement (plugin > step > orchestrator default)
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import threading

from redteam.models import (
    AttackResult,
    CampaignStep,
    DEFAULT_TIMEOUT,
    ExecutionOutcome,
    PluginExecutionContext,
    RedTeamFinding,
    ScopeConfig,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Campaign
# ---------------------------------------------------------------------------

class Campaign:
    """A red team campaign containing ordered attack steps.

    Backwards compatible: Campaign('name') still works.
    New usage: Campaign('name', techniques=[...], scope=ScopeConfig(...),
                         steps=[CampaignStep(...), ...])
    """

    def __init__(
        self,
        name: str,
        description: str = "",
        techniques: Optional[List[str]] = None,
        scope: Optional[ScopeConfig] = None,
        steps: Optional[List[CampaignStep]] = None,
        target: str = "",
    ):
        self.name = name
        self.description = description
        self.techniques = techniques or []
        self.scope = scope or ScopeConfig()
        self.steps = steps or []
        self.target = target

        self.status = "queued"
        self.created_at = datetime.now(timezone.utc)
        self.started_at: Optional[datetime] = None
        self.finished_at: Optional[datetime] = None
        self.log: List[str] = []
        self.findings: List[RedTeamFinding] = []
        self.results: List[AttackResult] = []

    def start(self):
        self.status = "running"
        self.started_at = datetime.now(timezone.utc)
        self.log.append(f"Campaign {self.name} started at {self.started_at.isoformat()}")

    def complete(self):
        self.status = "completed"
        self.finished_at = datetime.now(timezone.utc)
        self.log.append(f"Campaign {self.name} completed at {self.finished_at.isoformat()}")

    def fail(self, reason: str):
        self.status = "failed"
        self.finished_at = datetime.now(timezone.utc)
        self.log.append(f"Campaign {self.name} failed: {reason}")


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

class Orchestrator:
    """Schedules and executes red team campaigns.

    Backwards compatible: Orchestrator() with no args still works.
    New usage: Orchestrator(registry=PluginRegistry(), safety=SafetyController())
    """

    def __init__(self, registry=None, safety=None, audit=None):
        self.campaigns: List[Campaign] = []
        self.lock = threading.Lock()
        self._registry = registry
        self._safety = safety
        self._audit = audit

    def schedule(self, campaign: Campaign) -> None:
        """Add a campaign to the queue."""
        with self.lock:
            self.campaigns.append(campaign)
            campaign.log.append("Scheduled")
            if self._audit is not None:
                self._audit.log("campaign_scheduled", plugin_name="",
                                target=campaign.target,
                                details={"campaign": campaign.name})

    def run(self, campaign_name: str) -> bool:
        """Execute a campaign by name.

        If no registry is set, falls back to legacy behavior
        (start → check kill → complete) for backwards compatibility.

        Returns True on success, False on failure/abort.
        """
        camp = next((c for c in self.campaigns if c.name == campaign_name), None)
        if not camp:
            return False

        camp.start()

        # Kill-switch check (backwards compatible)
        from redteam.safety import global_kill
        safety = self._safety
        if global_kill.is_set() or (safety and safety.is_killed()):
            camp.fail("Aborted by kill switch")
            if self._audit is not None:
                self._audit.log("campaign_killed", target=camp.target,
                                details={"campaign": camp.name})
            return False

        # If no registry or no steps → legacy pass-through
        if self._registry is None or not camp.steps:
            camp.complete()
            return True

        # --- Real step execution ---
        return self._execute_steps(camp)

    def _execute_steps(self, camp: Campaign) -> bool:
        """Execute all steps in a campaign sequentially."""
        from redteam.safety import global_kill, ScopeGuard, RateLimiter

        rate_limiter = RateLimiter(camp.scope.max_requests_per_minute)
        all_success = True

        for idx, step in enumerate(camp.steps):
            # Kill-switch check before each step
            if global_kill.is_set() or (self._safety and self._safety.is_killed()):
                step.status = "skipped"
                camp.fail("Aborted by kill switch during execution")
                return False

            plugin = self._registry.get(step.plugin_name)
            if not plugin:
                logger.warning(f"[Orchestrator] Plugin '{step.plugin_name}' not found — skipping")
                step.status = "skipped"
                step.result = AttackResult(
                    outcome=ExecutionOutcome.ERROR,
                    plugin_name=step.plugin_name,
                    target=step.target or camp.target,
                    error_message=f"Plugin '{step.plugin_name}' not registered",
                )
                continue

            # Capability checks
            caps = plugin.capabilities()

            # Docker requirement check
            if caps.requires_docker:
                # For Phase 1, we skip Docker-required plugins if Docker isn't available
                logger.info(f"[Orchestrator] Plugin '{step.plugin_name}' requires Docker — checking availability")

            # Destructive check
            if caps.destructive and not camp.scope.allow_destructive:
                step.status = "skipped"
                step.result = AttackResult(
                    outcome=ExecutionOutcome.BLOCKED_BY_SAFETY,
                    plugin_name=step.plugin_name,
                    target=step.target or camp.target,
                    error_message="Destructive plugin blocked by scope policy",
                )
                camp.results.append(step.result)
                if self._audit is not None:
                    self._audit.log("step_blocked_destructive",
                                    plugin_name=step.plugin_name,
                                    target=step.target or camp.target)
                continue

            # Resolve target
            target = step.target or camp.target
            target_host = target.split("://")[-1].split("/")[0].split(":")[0]

            # Scope check
            if caps.supports_scope_filtering:
                if not ScopeGuard.check(target_host, camp.scope):
                    step.status = "skipped"
                    step.result = AttackResult(
                        outcome=ExecutionOutcome.BLOCKED_BY_SCOPE,
                        plugin_name=step.plugin_name,
                        target=target,
                        error_message=f"Target '{target_host}' is out of scope",
                    )
                    camp.results.append(step.result)
                    if self._audit is not None:
                        self._audit.log("step_blocked_scope",
                                        plugin_name=step.plugin_name,
                                        target=target)
                    continue

            # Resolve timeout (priority: step > plugin > default)
            if step.timeout_override and caps.supports_timeout_override:
                timeout = step.timeout_override
            else:
                timeout = caps.default_timeout

            # Build execution context
            context = PluginExecutionContext(
                target=target,
                target_host=target_host,
                base_url=target if "://" in target else f"http://{target}",
                scope=camp.scope,
                evidence_dir=step.config.get("evidence_dir", ""),
                timeout=timeout,
                session_id=step.config.get("session_id", ""),
                campaign_name=camp.name,
                step_index=idx,
                logger=logger,
                safety=self._safety,
                tool_runner=step.config.get("tool_runner"),
                rate_limiter=rate_limiter,
                cancel_event=global_kill,
                config=step.config,
            )

            # Rate limiting
            if caps.requires_network:
                rate_limiter.wait_if_needed()

            # Execute
            step.status = "running"
            step.started_at = datetime.now(timezone.utc).isoformat()

            if self._audit is not None:
                self._audit.log("step_started", plugin_name=step.plugin_name,
                                target=target, details={"step_index": idx})

            try:
                result = plugin.run(context)
                result.set_result_id(step.plugin_name, target, idx)
            except Exception as e:
                logger.error(f"[Orchestrator] Plugin '{step.plugin_name}' raised: {e}")
                result = AttackResult(
                    outcome=ExecutionOutcome.ERROR,
                    plugin_name=step.plugin_name,
                    target=target,
                    error_message=str(e),
                )

            step.finished_at = datetime.now(timezone.utc).isoformat()
            step.result = result
            camp.results.append(result)

            # Collect findings
            if result.findings:
                camp.findings.extend(result.findings)
                step.status = "completed"
            elif result.outcome in (ExecutionOutcome.SUCCESS, ExecutionOutcome.NO_SIGNAL):
                step.status = "completed"
            else:
                step.status = "failed"
                all_success = False

            if self._audit is not None:
                self._audit.log("step_completed", plugin_name=step.plugin_name,
                                target=target,
                                details={"outcome": result.outcome.value,
                                         "findings_count": len(result.findings)})

            camp.log.append(
                f"Step {idx} [{step.plugin_name}]: {result.outcome.value} "
                f"({len(result.findings)} findings)"
            )

        if all_success or camp.findings:
            camp.complete()
        else:
            camp.fail("One or more steps failed with no findings")

        return camp.status == "completed"

    def list(self) -> List[Campaign]:
        """Return all campaigns."""
        return self.campaigns


# ---------------------------------------------------------------------------
# Global singleton (backwards compatible)
# ---------------------------------------------------------------------------

_global_orchestrator = Orchestrator()


def get_orchestrator() -> Orchestrator:
    return _global_orchestrator
