"""
core/scan_profiles.py
Unified Scan Profile Definitions.

Defines the four scan profiles and their exact mapping to
execution phases, plugin groups, and safety requirements.

Profiles:
  Quick       → Discovery + Baseline (safe, fast)
  Core        → Quick + Active web probes (XSS, SQLi, CSRF, DirBrute)
  Deep        → Core + Infrastructure recon (ports, SSL, subdomains, tech)
  Adversarial → Deep + Credential/secret testing + full campaign orchestration

This file is the Single Source of Truth for profile→execution mapping.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, FrozenSet, List, Set


class ScanProfile(str, Enum):
    """User-facing scan profile names."""
    QUICK = "quick"
    CORE = "core"
    DEEP = "deep"
    ADVERSARIAL = "adversarial"


class ScanPhase(str, Enum):
    """Internal execution phases."""
    DISCOVERY = "discovery"
    BASELINE = "baseline"
    ACTIVE_PROBES = "active_probes"
    INFRASTRUCTURE = "infrastructure"
    ADVERSARIAL = "adversarial"
    REPORTING = "reporting"


# ---------------------------------------------------------------------------
# Plugin Groups — which plugins belong to which phase
# ---------------------------------------------------------------------------

PHASE_PLUGINS: Dict[ScanPhase, List[str]] = {
    ScanPhase.BASELINE: [
        "header_analyzer",
    ],
    ScanPhase.ACTIVE_PROBES: [
        "xss_scanner",
        "sqli_scanner",
        "csrf_detector",
        "dir_bruteforce",
    ],
    ScanPhase.INFRASTRUCTURE: [
        "port_scanner",
        "ssl_analyzer",
        "subdomain_discovery",
        "tech_fingerprint",
    ],
    ScanPhase.ADVERSARIAL: [
        "credential_checker",
        "default_creds",
        "api_key_scanner",
    ],
}

# ---------------------------------------------------------------------------
# Profile → Phase Mapping (explicit, non-ambiguous)
# ---------------------------------------------------------------------------

PROFILE_PHASES: Dict[ScanProfile, List[ScanPhase]] = {
    ScanProfile.QUICK: [
        ScanPhase.DISCOVERY,
        ScanPhase.BASELINE,
        ScanPhase.REPORTING,
    ],
    ScanProfile.CORE: [
        ScanPhase.DISCOVERY,
        ScanPhase.BASELINE,
        ScanPhase.ACTIVE_PROBES,
        ScanPhase.REPORTING,
    ],
    ScanProfile.DEEP: [
        ScanPhase.DISCOVERY,
        ScanPhase.BASELINE,
        ScanPhase.ACTIVE_PROBES,
        ScanPhase.INFRASTRUCTURE,
        ScanPhase.REPORTING,
    ],
    ScanProfile.ADVERSARIAL: [
        ScanPhase.DISCOVERY,
        ScanPhase.BASELINE,
        ScanPhase.ACTIVE_PROBES,
        ScanPhase.INFRASTRUCTURE,
        ScanPhase.ADVERSARIAL,
        ScanPhase.REPORTING,
    ],
}


@dataclass(frozen=True)
class ProfileSpec:
    """Complete specification for a scan profile."""
    profile: ScanProfile
    phases: tuple
    plugins: tuple
    requires_consent: bool = False
    requires_role: str = ""
    estimated_minutes: int = 5
    description_en: str = ""
    description_ar: str = ""


def get_profile_spec(profile: ScanProfile) -> ProfileSpec:
    """Return the full specification for a profile."""
    phases = tuple(PROFILE_PHASES[profile])

    # Collect plugins from all active phases
    plugins = []
    for phase in phases:
        plugins.extend(PHASE_PLUGINS.get(phase, []))
    plugins = tuple(dict.fromkeys(plugins))  # Deduplicate, preserve order

    specs = {
        ScanProfile.QUICK: ProfileSpec(
            profile=ScanProfile.QUICK,
            phases=phases,
            plugins=plugins,
            requires_consent=False,
            estimated_minutes=2,
            description_en="Fast security baseline: headers and basic checks.",
            description_ar="فحص أساسي سريع: رؤوس الأمان والفحوصات الأساسية.",
        ),
        ScanProfile.CORE: ProfileSpec(
            profile=ScanProfile.CORE,
            phases=phases,
            plugins=plugins,
            requires_consent=False,
            estimated_minutes=8,
            description_en="Standard vulnerability probes: XSS, SQLi, CSRF, directory scanning.",
            description_ar="فحص الثغرات القياسي: XSS, SQLi, CSRF, فحص المجلدات.",
        ),
        ScanProfile.DEEP: ProfileSpec(
            profile=ScanProfile.DEEP,
            phases=phases,
            plugins=plugins,
            requires_consent=False,
            estimated_minutes=15,
            description_en="Deep analysis: Core + network ports, SSL, subdomains, tech fingerprint.",
            description_ar="تحليل عميق: فحص الويب + المنافذ، SSL، النطاقات الفرعية، بصمة التقنيات.",
        ),
        ScanProfile.ADVERSARIAL: ProfileSpec(
            profile=ScanProfile.ADVERSARIAL,
            phases=phases,
            plugins=plugins,
            requires_consent=True,
            requires_role="admin",
            estimated_minutes=25,
            description_en="Full adversarial validation: Deep + credential testing, secret scanning, campaign execution.",
            description_ar="فحص هجومي كامل: تحليل عميق + اختبار بيانات الاعتماد، كشف الأسرار، تنفيذ الحملات.",
        ),
    }
    return specs[profile]


def get_plugins_for_profile(profile: ScanProfile) -> List[str]:
    """Return the ordered list of plugin names for a profile."""
    spec = get_profile_spec(profile)
    return list(spec.plugins)


def get_phases_for_profile(profile: ScanProfile) -> List[ScanPhase]:
    """Return the ordered list of phases for a profile."""
    return PROFILE_PHASES[profile]


def resolve_profile(value: str) -> ScanProfile:
    """Resolve a profile string to a ScanProfile enum.

    Supports backward compatibility:
      - "standard" → CORE
      - "deep" → DEEP
      - "" or None → CORE (default)
    """
    if not value:
        return ScanProfile.CORE

    value = value.strip().lower()

    # Backward compat mapping
    compat_map = {
        "standard": ScanProfile.CORE,
        "deep": ScanProfile.DEEP,
    }
    if value in compat_map:
        return compat_map[value]

    try:
        return ScanProfile(value)
    except ValueError:
        return ScanProfile.CORE


def validate_adversarial_consent(profile: ScanProfile, consent: bool = False, user_role: str = "") -> tuple:
    """Validate that Adversarial profile has proper authorization.

    Returns:
        (allowed: bool, reason: str)
    """
    spec = get_profile_spec(profile)

    if not spec.requires_consent:
        return True, "Profile does not require consent."

    if not consent:
        return False, (
            "Adversarial profile requires explicit consent. "
            "Set 'adversarial_consent: true' in the request."
        )

    if spec.requires_role and user_role not in ("admin", "super_admin", spec.requires_role):
        return False, (
            f"Adversarial profile requires role '{spec.requires_role}'. "
            f"Current role: '{user_role}'."
        )

    return True, "Consent and role verified."
