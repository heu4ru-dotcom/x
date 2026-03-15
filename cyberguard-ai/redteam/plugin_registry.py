"""
redteam/plugin_registry.py
Plugin registration, lookup, and auto-discovery.

Supports:
  - register / get / list_all (manual)
  - discover(directory) (auto-discovery from Phase 2)
  - register_builtins() (loads all built-in plugins)
  - filter_by_category (web, network, recon, ...)
  - filter_by_mitre (T1190, T1059.007, ...)
  - coverage_report (which techniques are covered by registered plugins)
"""

from __future__ import annotations

import importlib
import inspect
import logging
import os
import sys
from typing import Dict, List, Optional, Set

from redteam.plugin_base import RedTeamPlugin

logger = logging.getLogger(__name__)


class PluginRegistry:
    """Central registry for Red Team plugins.

    Usage:
        registry = PluginRegistry()
        registry.register(HeaderAnalyzerPlugin())
        registry.register(XSSPlugin())

        plugin = registry.get("header_analyzer")
        web_plugins = registry.filter_by_category("web")
        coverage = registry.coverage_report(["T1190", "T1059", "T1083"])
    """

    def __init__(self):
        self._plugins: Dict[str, RedTeamPlugin] = {}

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, plugin: RedTeamPlugin) -> None:
        """Register a plugin instance by its name.

        Raises ValueError if a plugin with the same name is already registered.
        """
        name = plugin.name()
        if name in self._plugins:
            raise ValueError(
                f"Plugin '{name}' is already registered. "
                f"Use a unique name or unregister first."
            )
        self._plugins[name] = plugin
        logger.info(f"[PluginRegistry] Registered plugin: {plugin.describe()}")

    def unregister(self, name: str) -> bool:
        """Remove a plugin by name. Returns True if found and removed."""
        if name in self._plugins:
            del self._plugins[name]
            logger.info(f"[PluginRegistry] Unregistered plugin: {name}")
            return True
        return False

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def get(self, name: str) -> Optional[RedTeamPlugin]:
        """Get a plugin by exact name. Returns None if not found."""
        return self._plugins.get(name)

    def list_all(self) -> List[RedTeamPlugin]:
        """Return all registered plugins."""
        return list(self._plugins.values())

    def list_names(self) -> List[str]:
        """Return all registered plugin names."""
        return list(self._plugins.keys())

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def filter_by_category(self, category: str) -> List[RedTeamPlugin]:
        """Return plugins matching the given category."""
        cat_lower = category.lower()
        return [p for p in self._plugins.values() if p.category().lower() == cat_lower]

    def filter_by_mitre(self, technique_id: str) -> List[RedTeamPlugin]:
        """Return plugins that exercise the given MITRE ATT&CK technique."""
        tid = technique_id.upper()
        return [p for p in self._plugins.values() if tid in [m.upper() for m in p.mitre_ids()]]

    def filter_by_capability(self, **kwargs) -> List[RedTeamPlugin]:
        """Filter plugins by capability flags.

        Example: registry.filter_by_capability(requires_docker=False, destructive=False)
        """
        results = []
        for plugin in self._plugins.values():
            caps = plugin.capabilities()
            match = True
            for key, expected in kwargs.items():
                if hasattr(caps, key) and getattr(caps, key) != expected:
                    match = False
                    break
            if match:
                results.append(plugin)
        return results

    # ------------------------------------------------------------------
    # MITRE Coverage
    # ------------------------------------------------------------------

    def covered_techniques(self) -> Set[str]:
        """Return the set of all MITRE technique IDs covered by registered plugins."""
        techniques: Set[str] = set()
        for plugin in self._plugins.values():
            techniques.update(plugin.mitre_ids())
        return techniques

    def coverage_report(self, technique_universe: List[str]) -> Dict:
        """Compare registered plugin coverage against a technique universe.

        Returns:
            {
                "total_techniques": int,
                "covered": int,
                "uncovered": int,
                "coverage_pct": float,
                "covered_ids": [...],
                "uncovered_ids": [...],
                "plugin_technique_map": {"plugin_name": ["T1190", ...], ...}
            }
        """
        universe = set(t.upper() for t in technique_universe)
        covered = self.covered_techniques()
        covered_in_universe = universe & covered
        uncovered = universe - covered

        plugin_map = {
            p.name(): p.mitre_ids()
            for p in self._plugins.values()
        }

        return {
            "total_techniques": len(universe),
            "covered": len(covered_in_universe),
            "uncovered": len(uncovered),
            "coverage_pct": (len(covered_in_universe) / len(universe) * 100) if universe else 0.0,
            "covered_ids": sorted(covered_in_universe),
            "uncovered_ids": sorted(uncovered),
            "plugin_technique_map": plugin_map,
        }

    # ------------------------------------------------------------------
    # Auto-Discovery (Phase 2)
    # ------------------------------------------------------------------

    def discover(self, directory: str) -> int:
        """Scan a directory for Python files containing RedTeamPlugin subclasses.

        Imports each .py file, finds concrete RedTeamPlugin subclasses,
        instantiates them, and registers them.

        Args:
            directory: Absolute path to directory containing plugin files.

        Returns:
            Number of plugins discovered and registered.
        """
        if not os.path.isdir(directory):
            logger.warning(f"[PluginRegistry] Discovery directory not found: {directory}")
            return 0

        registered_count = 0

        # Ensure the parent package is importable
        parent_dir = os.path.dirname(directory)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)

        package_name = os.path.basename(os.path.dirname(directory)) + "." + os.path.basename(directory)

        for filename in sorted(os.listdir(directory)):
            if not filename.endswith(".py") or filename.startswith("_"):
                continue

            module_name = f"redteam.plugins.{filename[:-3]}"

            try:
                module = importlib.import_module(module_name)
            except Exception as e:
                logger.warning(
                    f"[PluginRegistry] Failed to import {module_name}: {e}"
                )
                continue

            # Find all concrete RedTeamPlugin subclasses in the module
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (
                    inspect.isclass(attr)
                    and issubclass(attr, RedTeamPlugin)
                    and attr is not RedTeamPlugin
                    and not inspect.isabstract(attr)
                ):
                    try:
                        instance = attr()
                        if instance.name() not in self._plugins:
                            self.register(instance)
                            registered_count += 1
                    except Exception as e:
                        logger.warning(
                            f"[PluginRegistry] Failed to instantiate {attr_name}: {e}"
                        )

        logger.info(
            f"[PluginRegistry] Discovery complete: {registered_count} plugins "
            f"from {directory}"
        )
        return registered_count

    def register_builtins(self) -> int:
        """Register all built-in plugins from the plugins/ directory.

        Convenience method that discovers plugins from the default location.

        Returns:
            Number of plugins registered.
        """
        plugins_dir = os.path.join(os.path.dirname(__file__), "plugins")
        return self.discover(plugins_dir)

    # ------------------------------------------------------------------
    # Info
    # ------------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._plugins)

    def __repr__(self) -> str:
        return f"<PluginRegistry plugins={len(self._plugins)}>"
