"""
core/app_settings.py
Persistent application settings store.

Handles global flags like 'single_scan_mode' using a simple JSON file
to ensure persistence across application restarts.
"""

import json
import os
import logging
from threading import Lock
from pathlib import Path

logger = logging.getLogger(__name__)

SETTINGS_FILE = Path(__file__).resolve().parents[1] / "storage" / "app_settings.json"

class AppSettings:
    """Thread-safe persistent settings manager."""
    _instance = None
    _lock = Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(AppSettings, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if self._initialized:
            return
        
        self.lock = Lock()
        self.defaults = {
            "single_scan_mode": False,
            "max_concurrent_scans": 5,  # Future use
            "maintenance_mode": False,
        }
        self.settings = self.defaults.copy()
        self._load()
        self._initialized = True

    def _load(self):
        """Load settings from disk."""
        if not SETTINGS_FILE.exists():
            self._save()
            return

        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                # Only update keys that exist in defaults to avoid pollution
                for key in self.defaults:
                    if key in data:
                        self.settings[key] = data[key]
        except Exception as e:
            logger.error(f"Failed to load app_settings.json: {e}")

    def _save(self):
        """Save settings to disk."""
        try:
            SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=4)
        except Exception as e:
            logger.error(f"Failed to save app_settings.json: {e}")

    def get(self, key, default=None):
        """Get a setting value."""
        with self.lock:
            return self.settings.get(key, default)

    def set(self, key, value):
        """Set a setting value and persist it."""
        with self.lock:
            if key not in self.defaults:
                logger.warning(f"Setting unknown key: {key}")
            self.settings[key] = value
            self._save()

# Global singleton instance
app_settings = AppSettings()
