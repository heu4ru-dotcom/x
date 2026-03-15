"""
core/unified_scan_engine.py
Unified Scan Engine — Profile-Driven Execution.

The single authoritative scan execution path for all profiles.
Replaces the old dual Standard/RedTeam model.

Usage:
    from core.unified_scan_engine import UnifiedScanEngine
    from core.scan_profiles import ScanProfile

    engine = UnifiedScanEngine()
    result = engine.run("http://example.com", ScanProfile.CORE)
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from core.scan_profiles import (
    ScanProfile,
    ScanPhase,
    PHASE_PLUGINS,
    PROFILE_PHASES,
    get_profile_spec,
    get_plugins_for_profile,
    validate_adversarial_consent,
)
from redteam.models import (
    AttackResult,
    CampaignStep,
    ExecutionOutcome,
    PluginExecutionContext,
    RedTeamFinding,
    ScopeConfig,
)
from redteam.orchestrator import Campaign, Orchestrator
from redteam.plugin_registry import PluginRegistry
from redteam.safety import AuditLogger, ScopeGuard, global_kill
from redteam.finding_adapter import adapt_results_to_canonical, adapt_to_canonical
from redteam.redteam_report import build_report_contract

logger = logging.getLogger(__name__)


class UnifiedScanResult:
    """Result of a unified scan execution."""

    def __init__(self, target: str, profile: ScanProfile):
        self.target = target
        self.profile = profile
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.finished_at: Optional[str] = None
        self.phases_executed: List[str] = []
        self.findings: List[RedTeamFinding] = []
        self.results: List[AttackResult] = []
        self.errors: List[str] = []
        self.status: str = "running"

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def risk_level(self) -> str:
        if not self.findings:
            return "Info"
        from redteam.scoring import severity_distribution
        sev = severity_distribution(self.findings)
        if sev.get("Critical", 0) > 0:
            return "Critical"
        if sev.get("High", 0) > 0:
            return "High"
        if sev.get("Medium", 0) > 0:
            return "Medium"
        return "Low"

    def to_report_contract(self, scan_id: str = "") -> Dict:
        """Convert to SecurityReportContractV2-compatible dict."""
        # Build a lightweight Campaign-like object for the report adapter
        class _CampaignProxy:
            pass
        proxy = _CampaignProxy()
        proxy.name = scan_id or f"scan-{self.profile.value}"
        proxy.target = self.target
        proxy.findings = self.findings
        proxy.results = self.results
        return build_report_contract(proxy, scan_id=scan_id)


class UnifiedScanEngine:
    """
    Single scan engine that drives all profiles.
    
    Internally uses the Red Team PluginRegistry and Orchestrator
    to execute the appropriate plugins based on the selected profile.
    """

    def __init__(
        self,
        registry: Optional[PluginRegistry] = None,
        on_phase_start: Optional[Callable] = None,
        on_phase_end: Optional[Callable] = None,
        on_finding: Optional[Callable] = None,
    ):
        self.registry = registry or PluginRegistry()
        if not self.registry.list_all():
            self.registry.register_builtins()

        self.audit = AuditLogger()
        self._on_phase_start = on_phase_start
        self._on_phase_end = on_phase_end
        self._on_finding = on_finding

    def run(
        self,
        target: str,
        profile: ScanProfile,
        scope: Optional[ScopeConfig] = None,
        config: Optional[Dict[str, Any]] = None,
        adversarial_consent: bool = False,
        user_role: str = "",
        evidence_dir: str = "",
    ) -> UnifiedScanResult:
        """Execute a unified scan against the target.

        Args:
            target: Target URL or host.
            profile: Scan profile to use.
            scope: Scope config (auto-created if None).
            config: Plugin-level config overrides.
            adversarial_consent: Explicit consent for Adversarial profile.
            user_role: User's role for authorization checks.
            evidence_dir: Directory for evidence files.

        Returns:
            UnifiedScanResult with all findings and metadata.
        """
        scan_result = UnifiedScanResult(target, profile)
        config = config or {}

        # --- Safety: Adversarial consent check ---
        allowed, reason = validate_adversarial_consent(
            profile, consent=adversarial_consent, user_role=user_role
        )
        if not allowed:
            scan_result.status = "blocked"
            scan_result.errors.append(reason)
            scan_result.finished_at = datetime.now(timezone.utc).isoformat()
            self.audit.log(f"BLOCKED: {target} profile={profile.value} reason={reason}")
            return scan_result

        # --- Build scope ---
        if scope is None:
            scope = ScopeConfig(
                allowed_targets=[target],
                max_requests_per_minute=120,
            )

        # --- Get phases and plugins for this profile ---
        phases = PROFILE_PHASES[profile]
        spec = get_profile_spec(profile)
        self.audit.log(
            f"SCAN_START: target={target} profile={profile.value} "
            f"phases={len(phases)} plugins={len(spec.plugins)}"
        )

        # --- Execute each phase ---
        for phase in phases:
            if global_kill.is_set():
                scan_result.status = "killed"
                scan_result.errors.append("Global kill switch activated.")
                break

            # Discovery and Reporting are handled externally
            if phase in (ScanPhase.DISCOVERY, ScanPhase.REPORTING):
                scan_result.phases_executed.append(phase.value)
                if self._on_phase_start:
                    self._on_phase_start(phase.value, target)
                if self._on_phase_end:
                    self._on_phase_end(phase.value, target, [])
                continue

            plugin_names = PHASE_PLUGINS.get(phase, [])
            if not plugin_names:
                continue

            # Notify phase start
            if self._on_phase_start:
                self._on_phase_start(phase.value, target)

            # Build campaign steps for this phase
            steps = []
            for pname in plugin_names:
                plugin = self.registry.get(pname)
                if plugin is None:
                    logger.warning(f"Plugin '{pname}' not found in registry, skipping.")
                    continue
                step_config = config.get(pname, {})
                steps.append(CampaignStep(plugin_name=pname, config=step_config))

            if not steps:
                scan_result.phases_executed.append(phase.value)
                continue

            # Create internal campaign for this phase
            campaign = Campaign(
                name=f"phase_{phase.value}",
                target=target,
                scope=scope,
                steps=steps,
            )

            # Execute via orchestrator
            orchestrator = Orchestrator(registry=self.registry, audit=self.audit)
            orchestrator.schedule(campaign)
            orchestrator.run(campaign.name)

            # Collect results
            scan_result.results.extend(campaign.results)
            scan_result.findings.extend(campaign.findings)
            scan_result.phases_executed.append(phase.value)

            # Notify findings
            if self._on_finding and campaign.findings:
                for f in campaign.findings:
                    self._on_finding(f)

            # Notify phase end
            if self._on_phase_end:
                self._on_phase_end(phase.value, target, campaign.findings)

        # --- Finalize ---
        scan_result.finished_at = datetime.now(timezone.utc).isoformat()
        scan_result.status = "completed" if not scan_result.errors else "completed_with_errors"

        self.audit.log(
            f"SCAN_END: target={target} profile={profile.value} "
            f"findings={scan_result.total_findings} risk={scan_result.risk_level}"
        )

        return scan_result

    def get_canonical_findings(self, scan_result: UnifiedScanResult) -> List[Dict]:
        """Convert all findings to canonical finding_contract format."""
        all_canonical = []
        for result in scan_result.results:
            all_canonical.extend(adapt_results_to_canonical(result))
        return all_canonical
