"""
ScanProfileManager — Configuration profiles for CyberGuard-AI scans.

Manages predefined settings (quick, deep, red_team) to allow users
to quickly switch scan behaviors and intensity.
"""

import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

class ScanProfile:
    def __init__(self, name: str, settings: Dict[str, Any]):
        self.name = name
        self.settings = settings

class ScanProfileManager:
    """
    Registry for scan configuration profiles.
    """

    def __init__(self):
        self._profiles = {
            "quick_scan": ScanProfile("Quick Scan", {
                "phases": ["RT0", "RT1", "RT5"],
                "crawler_depth": 2,
                "fuzzing_limit": 5,
                "aggressiveness": "low"
            }),
            "deep_scan": ScanProfile("Deep Scan", {
                "phases": ["RT0", "RT1", "RT2", "RT3", "RT4", "RT5"],
                "crawler_depth": 5,
                "fuzzing_limit": 50,
                "aggressiveness": "high"
            }),
            "red_team_scan": ScanProfile("Red Team Scan", {
                "phases": ["RT0", "RT1", "RT2", "RT3", "RT4", "RT5"],
                "crawler_depth": 5,
                "fuzzing_limit": 100,
                "aggressiveness": "extreme",
                "redteam_enabled": True
            }),
            "api_scan": ScanProfile("API Focused Scan", {
                "phases": ["RT0", "RT1", "RT2", "RT5"],
                "crawler_depth": 3,
                "fuzzing_limit": 20,
                "aggressiveness": "medium",
                "focus": "api"
            })
        }

    def get_profile(self, profile_name: str) -> Optional[Dict[str, Any]]:
        profile = self._profiles.get(profile_name)
        if profile:
            return profile.settings
        return None

    def list_profiles(self) -> Dict[str, str]:
        return {k: v.name for k, v in self._profiles.items()}
