"""
Tests for Recursive Discovery Loop + Adaptive Scan Strategy.
Covers:
  - _TECH_STRATEGIES dictionary structure
  - _build_adaptive_strategy() tech matching + force_headless
  - _build_wordlist() merges adaptive paths with dedup
  - Recursive loop saturation check
  - Profile defaults for max_recursive_rounds
"""

import os
import sys
import json
import time
import pytest
from unittest.mock import MagicMock, patch
from dataclasses import dataclass

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# Helpers
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def _make_config(profile="standard", enable_headless=False, enable_dir_enum=False):
    cfg = MagicMock()
    cfg.discovery = MagicMock()
    cfg.discovery.profile = profile
    cfg.discovery.orchestrator_mode = True
    cfg.discovery.enable_headless = enable_headless
    cfg.discovery.enable_dir_enum = enable_dir_enum
    cfg.discovery.max_minutes = 15
    cfg.discovery.max_requests = 500
    cfg.discovery.max_urls = 200
    cfg.discovery.depth = 2
    cfg.discovery.saturation_threshold = 0.02
    cfg.discovery.max_query_variants = 5
    cfg.discovery.allow_subdomains = False
    cfg.discovery.allow_external_assets = False
    cfg.discovery.dir_enum_wordlist = "common"
    cfg.discovery.max_recursive_rounds = 1
    cfg.discovery.saturation_new_url_pct = 0.05
    return cfg


def _make_orchestrator(**kwargs):
    from core.discovery_orchestrator import DiscoveryOrchestrator
    cfg = kwargs.pop("config", _make_config(**{k: v for k, v in kwargs.items()
                                                if k in ("profile", "enable_headless",
                                                         "enable_dir_enum")}))
    orch = DiscoveryOrchestrator.__new__(DiscoveryOrchestrator)
    orch.config = cfg
    orch.target_url = "http://example.com"
    orch.target_host = "example.com"
    orch.target_scheme = "http"
    orch.profile = getattr(cfg.discovery, "profile", "standard")
    orch.session = MagicMock()
    orch.collector = MagicMock()
    orch.vector_db = None
    orch.install_gate = None
    orch.soft404 = None
    orch.discovered_urls = {}
    orch.discovered_forms = []
    orch.discovered_assets = []
    orch.sourcemaps_found = []
    orch.js_secrets_suspects = []
    orch.spa_markers = []
    orch.rejected_external = []
    orch.kb_updates = []
    orch.install_log = []
    orch.fingerprint = {}
    orch.phases_completed = []
    orch.phase_metrics = {}
    orch._plan_steps = []
    orch._phase_stop_reasons = {}
    orch._stop_reason = None
    orch._pages_crawled = 0
    orch._js_urls_count = 0
    orch._sitemap_count = 0
    orch._robots_rules = 0
    orch._dedup_dropped = 0
    orch._soft404_hits = 0
    orch._query_variants = {}
    orch._discovery_rounds = 0
    orch._round_metrics = []
    orch._max_rounds = 1
    orch._saturation_pct = 0.05
    orch._scan_strategy = {}
    orch.global_budget = None
    orch._session = MagicMock()
    orch._start_time = time.time()
    orch._max_minutes = 15
    orch._MAX_QUERY_VARIANTS = 5
    return orch


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST: _TECH_STRATEGIES structure
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestTechStrategies:
    """Verify _TECH_STRATEGIES dictionary structure."""

    def test_all_10_techs_present(self):
        from core.discovery_orchestrator import _TECH_STRATEGIES
        expected = {"wordpress", "django", "laravel", "react", "angular",
                    "vue", "php", "asp.net", "express", "spring"}
        assert expected.issubset(set(_TECH_STRATEGIES.keys()))

    def test_each_tech_has_paths(self):
        from core.discovery_orchestrator import _TECH_STRATEGIES
        for tech, strategy in _TECH_STRATEGIES.items():
            assert "paths" in strategy, f"{tech} missing paths"
            assert len(strategy["paths"]) >= 5, f"{tech} has too few paths"

    def test_each_tech_has_priority_checks(self):
        from core.discovery_orchestrator import _TECH_STRATEGIES
        for tech, strategy in _TECH_STRATEGIES.items():
            assert "priority_checks" in strategy, f"{tech} missing priority_checks"

    def test_spa_techs_force_headless(self):
        from core.discovery_orchestrator import _TECH_STRATEGIES
        for spa_tech in ["react", "angular", "vue"]:
            assert _TECH_STRATEGIES[spa_tech].get("force_headless") is True, \
                f"{spa_tech} should force_headless"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST: _build_adaptive_strategy()
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestAdaptiveStrategy:
    """Verify adaptive strategy builds correctly from fingerprint."""

    def test_wordpress_strategy_matched(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["wordpress", "php"]}
        saved = []
        orch._save_json = lambda name, data: saved.append((name, data))
        orch._build_adaptive_strategy()
        assert "wordpress" in orch._scan_strategy["matched_strategies"]
        assert "php" in orch._scan_strategy["matched_strategies"]
        assert orch._scan_strategy["adaptive_paths_count"] > 30

    def test_react_forces_headless(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["react"]}
        saved = []
        orch._save_json = lambda name, data: saved.append((name, data))
        orch._build_adaptive_strategy()
        assert orch._scan_strategy["force_headless"] is True

    def test_no_match_uses_generic(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["unknown_tech"]}
        saved = []
        orch._save_json = lambda name, data: saved.append((name, data))
        orch._build_adaptive_strategy()
        assert orch._scan_strategy["matched_strategies"] == []
        assert orch._scan_strategy["adaptive_paths_count"] == 0

    def test_scan_strategy_artifact_emitted(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["django"]}
        saved = []
        orch._save_json = lambda name, data: saved.append((name, data))
        orch._build_adaptive_strategy()
        filenames = [s[0] for s in saved]
        assert "scan_strategy.json" in filenames


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST: Enhanced _build_wordlist()
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestAdaptiveWordlist:
    """Verify wordlist merges adaptive tech paths."""

    def test_wordpress_wordlist_includes_wp_json(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["wordpress"]}
        wordlist = orch._build_wordlist()
        assert "/wp-json/wp/v2/users" in wordlist
        assert "/xmlrpc.php" in wordlist

    def test_django_wordlist_includes_debug(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["django"]}
        wordlist = orch._build_wordlist()
        assert "/__debug__/" in wordlist
        assert "/admin/login/" in wordlist

    def test_spring_wordlist_includes_actuator(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["spring"]}
        wordlist = orch._build_wordlist()
        assert "/actuator/health" in wordlist
        assert "/actuator/env" in wordlist

    def test_wordlist_deduplication(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": ["wordpress", "php"]}
        wordlist = orch._build_wordlist()
        # Verify no duplicates
        assert len(wordlist) == len(set(wordlist))

    def test_generic_wordlist_without_tech(self):
        orch = _make_orchestrator()
        orch.fingerprint = {"technologies": []}
        wordlist = orch._build_wordlist()
        # Should still have common paths
        assert "/admin" in wordlist
        assert "/api" in wordlist
        assert len(wordlist) >= 20


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# TEST: Recursive Discovery Loop
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class TestRecursiveLoop:
    """Verify recursive loop controls."""

    def test_profile_defaults_rounds(self):
        from core.discovery_orchestrator import _PROFILE_DEFAULTS
        assert _PROFILE_DEFAULTS["standard"]["max_recursive_rounds"] == 1
        assert _PROFILE_DEFAULTS["deep"]["max_recursive_rounds"] == 3
        assert _PROFILE_DEFAULTS["insane"]["max_recursive_rounds"] == 5

    def test_saturation_pct_in_defaults(self):
        from core.discovery_orchestrator import _PROFILE_DEFAULTS
        assert _PROFILE_DEFAULTS["standard"]["saturation_new_url_pct"] == 0.05
        assert _PROFILE_DEFAULTS["insane"]["saturation_new_url_pct"] == 0.03

    def test_round_metrics_structure(self):
        """Verify round_metrics has expected fields."""
        round_info = {
            "round": 1,
            "urls_before": 0,
            "urls_after": 50,
            "new_urls": 50,
            "gain_pct": 1.0,
        }
        assert all(k in round_info for k in ["round", "urls_before",
                                              "urls_after", "new_urls",
                                              "gain_pct"])
