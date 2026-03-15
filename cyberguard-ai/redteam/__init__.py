"""
redteam — CyberGuard-AI Red Team Module

Adversarial validation platform with plugin architecture.
Designed for phased extensibility: add attack plugins without
modifying core code.

Phase 1: Core infrastructure (models, plugins, orchestrator, safety)
Phase 2: Web attack plugins (XSS, CSRF, Dir, SQLi)
Phase 3: Network & recon plugins (Nmap, subdomain, SSL)
"""

__version__ = "1.0.0"

from redteam.models import (
    AttackResult,
    CampaignStep,
    DEFAULT_TIMEOUT,
    ExecutionOutcome,
    PluginCapability,
    PluginExecutionContext,
    RedTeamFinding,
    ScopeConfig,
)
from redteam.plugin_base import RedTeamPlugin
from redteam.plugin_registry import PluginRegistry

__all__ = [
    "AttackResult",
    "CampaignStep",
    "DEFAULT_TIMEOUT",
    "ExecutionOutcome",
    "PluginCapability",
    "PluginExecutionContext",
    "PluginRegistry",
    "RedTeamFinding",
    "RedTeamPlugin",
    "ScopeConfig",
]
