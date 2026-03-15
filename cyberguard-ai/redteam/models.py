"""
redteam/models.py
Core data models for the CyberGuard-AI Red Team system.

All models are dataclasses — plain data carriers with no business logic.
Designed for deterministic serialization, deduplication, and evidence linking.

Timeout Policy (explicit):
    Priority order (highest wins):
        1. Plugin-level override via PluginCapability.default_timeout
        2. Campaign config via CampaignStep.timeout_override
        3. Orchestrator default (DEFAULT_TIMEOUT = 120s)
    If a plugin declares supports_timeout_override=False,
    only the plugin's own default_timeout is used.

Stable ID Policy:
    - RedTeamFinding.finding_id: deterministic hash of (title, finding_type, url, parameter)
    - AttackResult.result_id: deterministic hash of (plugin_name, target, step index context)
    Consumers should treat these as opaque strings suitable for dedup, linking, and persistence.

Type Annotation Policy:
    Fields typed as `Any` (logger, safety, tool_runner, cancel_event) are
    intentionally loose for Phase 1 to avoid circular imports and premature
    interface coupling. They MUST be migrated to typed Protocol/ABC abstractions
    once the execution path is proven stable. See TODO markers below.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT: int = 120  # seconds — orchestrator-level default


# ---------------------------------------------------------------------------
# Execution Outcome Taxonomy
# ---------------------------------------------------------------------------

class ExecutionOutcome(Enum):
    """Deterministic outcome of a single plugin execution.

    Every AttackResult MUST use exactly one of these values.
    This taxonomy drives telemetry, reporting, scoring, and debugging.
    """
    SUCCESS           = "success"            # Plugin ran, produced findings
    PARTIAL           = "partial"            # Ran but with incomplete coverage
    NO_SIGNAL         = "no_signal"          # Ran successfully, nothing found
    BLOCKED_BY_SCOPE  = "blocked_by_scope"   # Rejected by ScopeGuard
    BLOCKED_BY_SAFETY = "blocked_by_safety"  # Rejected by SafetyController / kill-switch
    TOOL_FAILURE      = "tool_failure"       # Underlying tool crashed / non-zero exit
    TIMEOUT           = "timeout"            # Exceeded allowed timeout
    ERROR             = "error"              # Unhandled exception in plugin code


# ---------------------------------------------------------------------------
# Plugin Capability Flags
# ---------------------------------------------------------------------------

@dataclass
class PluginCapability:
    """Machine-readable execution capabilities declared by every plugin.

    The orchestrator reads these flags to make safe routing decisions
    without hardcoding any plugin-specific behavior.
    """
    requires_network: bool = True
    requires_docker: bool = False
    safe_mode_supported: bool = True
    destructive: bool = False
    evidence_level: str = "stdout"      # "stdout" | "file" | "structured"
    supports_scope_filtering: bool = True
    supports_timeout_override: bool = True
    default_timeout: int = DEFAULT_TIMEOUT  # plugin's preferred timeout


# ---------------------------------------------------------------------------
# Scope Configuration
# ---------------------------------------------------------------------------

@dataclass
class ScopeConfig:
    """Defines the authorized attack surface for a campaign.

    Everything outside this scope MUST be rejected by ScopeGuard.
    """
    allowed_targets: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=list)
    max_requests_per_minute: int = 60
    allowed_ports: List[int] = field(default_factory=lambda: [80, 443])
    allow_destructive: bool = False


# ---------------------------------------------------------------------------
# Red Team Finding
# ---------------------------------------------------------------------------

def _make_finding_id(title: str, finding_type: str, url: str, parameter: str) -> str:
    """Deterministic, stable ID for dedup / evidence linking / persistence.

    Hash of (title, finding_type, url, parameter) — same inputs always
    produce the same ID regardless of execution time or environment.
    """
    raw = f"{title}|{finding_type}|{url}|{parameter}"
    return "rtf-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class RedTeamFinding:
    """A single vulnerability or observation discovered by a plugin.

    Distinct from the canonical finding in core/finding_contract.py.
    Use redteam/finding_adapter.py adapt_to_canonical() to convert.

    Confidence Mapping Policy (deterministic):
        RedTeamFinding.confidence  →  canonical confidence_label
        ─────────────────────────────────────────────────────────
        "CONFIRMED"                →  "CONFIRMED"
        "LIKELY"                   →  "LIKELY"
        "LEAD"                     →  "LEAD"
        (anything else)            →  "LEAD"  (safe downgrade)

    The mapping is 1:1 pass-through for valid values.
    Invalid values are always downgraded to LEAD (never promoted).
    """
    title: str
    severity: str                   # "Critical", "High", "Medium", "Low", "Info"
    finding_type: str               # e.g. "XSS", "Missing-Header", "SQLi"
    url: str = ""
    parameter: str = ""
    evidence_snippet: str = ""
    evidence_path: str = ""
    mitre_ids: List[str] = field(default_factory=list)
    remediation: str = ""
    confidence: str = "LEAD"        # "CONFIRMED" | "LIKELY" | "LEAD"
    metadata: Dict[str, Any] = field(default_factory=dict)

    # Stable deterministic ID — computed on first access, cached.
    _finding_id: str = field(default="", repr=False, compare=False)

    @property
    def finding_id(self) -> str:
        if not self._finding_id:
            object.__setattr__(
                self, "_finding_id",
                _make_finding_id(self.title, self.finding_type,
                                 self.url, self.parameter),
            )
        return self._finding_id


# ---------------------------------------------------------------------------
# Attack Result
# ---------------------------------------------------------------------------

def _make_result_id(plugin_name: str, target: str, step_index: int = 0) -> str:
    """Deterministic result ID for linking and persistence."""
    raw = f"{plugin_name}|{target}|{step_index}"
    return "rtr-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class AttackResult:
    """Outcome of a single plugin execution.

    Contains the execution outcome, any findings, raw output, and
    evidence file references.
    """
    outcome: ExecutionOutcome
    plugin_name: str
    target: str
    findings: List[RedTeamFinding] = field(default_factory=list)
    raw_output: str = ""
    evidence_files: List[str] = field(default_factory=list)
    duration_sec: float = 0.0
    error_message: str = ""
    started_at: str = ""
    finished_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    # Stable deterministic ID — set by orchestrator with step_index context
    _result_id: str = field(default="", repr=False, compare=False)

    @property
    def result_id(self) -> str:
        if not self._result_id:
            object.__setattr__(
                self, "_result_id",
                _make_result_id(self.plugin_name, self.target),
            )
        return self._result_id

    def set_result_id(self, plugin_name: str, target: str, step_index: int):
        """Explicitly set a deterministic result_id with step context."""
        object.__setattr__(
            self, "_result_id",
            _make_result_id(plugin_name, target, step_index),
        )


# ---------------------------------------------------------------------------
# Campaign Step
# ---------------------------------------------------------------------------

@dataclass
class CampaignStep:
    """A single step in a red team campaign."""
    plugin_name: str
    target: str = ""                # override per-step, or use campaign default
    status: str = "pending"         # pending | running | completed | failed | skipped
    result: Optional[AttackResult] = None
    timeout_override: Optional[int] = None   # overrides plugin default
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    config: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Plugin Execution Context
# ---------------------------------------------------------------------------

@dataclass
class PluginExecutionContext:
    """Everything a plugin needs to execute.

    Passed to RedTeamPlugin.run() as the single argument.
    Designed to be future-proof: adding fields here does not break
    existing plugin signatures.

    TODO (Phase 2+): Replace Any-typed fields with typed protocols:
      - logger      → logging.Logger (or a LoggerProtocol)
      - safety      → SafetyController (from redteam.safety)
      - tool_runner → ToolAdapterBridge (from redteam.tool_adapter_bridge)
      - cancel_event → threading.Event
      - rate_limiter → RateLimiter (from redteam.safety)
    These are typed as Any now to avoid circular imports during Phase 1.
    """
    target: str
    target_host: str
    base_url: str
    scope: ScopeConfig
    evidence_dir: str
    timeout: int = DEFAULT_TIMEOUT

    session_id: str = ""
    campaign_name: str = ""
    step_index: int = 0

    # --- Dependencies (TODO: type these as protocols in Phase 2+) ---
    logger: Any = None              # TODO → logging.Logger
    safety: Any = None              # TODO → SafetyController
    tool_runner: Any = None         # TODO → ToolAdapterBridge
    rate_limiter: Any = None        # TODO → RateLimiter
    cancel_event: Any = None        # TODO → threading.Event

    config: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
