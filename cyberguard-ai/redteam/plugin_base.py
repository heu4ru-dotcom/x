"""
redteam/plugin_base.py
Abstract base class for all Red Team attack plugins.

Every plugin MUST subclass RedTeamPlugin and implement all abstract methods.
The plugin declares its capabilities via capabilities() — the orchestrator
uses these flags to make safe routing and scheduling decisions.

Usage:
    class MyPlugin(RedTeamPlugin):
        def name(self) -> str: return "my_plugin"
        def category(self) -> str: return "web"
        def mitre_ids(self) -> List[str]: return ["T1190"]
        def capabilities(self) -> PluginCapability: return PluginCapability()
        def run(self, context: PluginExecutionContext) -> AttackResult: ...
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import List

from redteam.models import (
    AttackResult,
    ExecutionOutcome,
    PluginCapability,
    PluginExecutionContext,
)

logger = logging.getLogger(__name__)


class RedTeamPlugin(ABC):
    """Abstract base for all Red Team plugins.

    Subclasses self-register their MITRE ATT&CK technique IDs,
    capability flags, and category for orchestrator routing,
    coverage reports, and plugin filtering.
    """

    # ------------------------------------------------------------------
    # Abstract — every plugin MUST implement these
    # ------------------------------------------------------------------

    @abstractmethod
    def name(self) -> str:
        """Unique plugin identifier (lowercase, snake_case)."""
        ...

    @abstractmethod
    def category(self) -> str:
        """Plugin category: 'web', 'network', 'recon', 'auth', 'post_exploit'."""
        ...

    @abstractmethod
    def mitre_ids(self) -> List[str]:
        """MITRE ATT&CK technique IDs this plugin exercises.

        Example: ["T1190", "T1059.007"]
        Must return at least one ID for meaningful coverage tracking.
        """
        ...

    @abstractmethod
    def capabilities(self) -> PluginCapability:
        """Declare machine-readable execution capabilities.

        The orchestrator reads these to decide:
          - Docker vs. direct execution
          - Whether to allow destructive actions
          - Timeout override handling
          - Evidence collection strategy
        """
        ...

    @abstractmethod
    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Execute the plugin against the target described in context.

        This is the ONLY entry point for plugin execution.
        The context provides everything needed: target, scope, logger,
        tool_runner, safety controller, rate limiter, evidence directory.

        Returns an AttackResult with a deterministic ExecutionOutcome.
        """
        ...

    # ------------------------------------------------------------------
    # Default implementations — plugins CAN override
    # ------------------------------------------------------------------

    def validate_scope(self, context: PluginExecutionContext) -> bool:
        """Check whether the target is within authorized scope.

        Default: verifies target_host appears in scope.allowed_targets.
        Plugins may override for custom scope logic (e.g. path filtering).
        """
        if not context.scope or not context.scope.allowed_targets:
            return False
        target_host = context.target_host.lower().strip()
        for allowed in context.scope.allowed_targets:
            # Strip scheme and path for comparison
            normalized = allowed.lower().strip()
            normalized = normalized.split("://")[-1].split("/")[0].split(":")[0]
            if target_host == normalized:
                return True
        return False

    def describe(self) -> str:
        """Human-readable one-line description."""
        return f"[{self.category()}] {self.name()} — MITRE: {', '.join(self.mitre_ids())}"

    def __repr__(self) -> str:
        return f"<RedTeamPlugin:{self.name()}>"
