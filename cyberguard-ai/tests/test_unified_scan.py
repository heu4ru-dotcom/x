"""
tests/test_unified_scan.py
Tests for the Unified Scan Architecture (Migration Phase A).

Proves:
  - Profile definitions and phase/plugin mapping
  - Backward compat: "standard" → CORE, "deep" → DEEP
  - Adversarial consent + role enforcement
  - UnifiedScanEngine runs correct plugins per profile
  - Adversarial blocked without consent
  - Canonical findings output from all profiles
  - Report contract generation from scan results
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.scan_profiles import (
    ScanProfile,
    ScanPhase,
    PHASE_PLUGINS,
    PROFILE_PHASES,
    get_profile_spec,
    get_plugins_for_profile,
    get_phases_for_profile,
    resolve_profile,
    validate_adversarial_consent,
)
from core.unified_scan_engine import UnifiedScanEngine, UnifiedScanResult
from redteam.models import ScopeConfig, RedTeamFinding
from redteam.safety import global_kill


# =====================================================================
# 1. Profile Definitions
# =====================================================================

class TestScanProfiles:

    def test_four_profiles_exist(self):
        assert len(ScanProfile) == 4
        assert ScanProfile.QUICK.value == "quick"
        assert ScanProfile.CORE.value == "core"
        assert ScanProfile.DEEP.value == "deep"
        assert ScanProfile.ADVERSARIAL.value == "adversarial"

    def test_quick_phases(self):
        phases = get_phases_for_profile(ScanProfile.QUICK)
        assert ScanPhase.DISCOVERY in phases
        assert ScanPhase.BASELINE in phases
        assert ScanPhase.REPORTING in phases
        assert ScanPhase.ACTIVE_PROBES not in phases
        assert ScanPhase.INFRASTRUCTURE not in phases
        assert ScanPhase.ADVERSARIAL not in phases

    def test_core_phases(self):
        phases = get_phases_for_profile(ScanProfile.CORE)
        assert ScanPhase.ACTIVE_PROBES in phases
        assert ScanPhase.INFRASTRUCTURE not in phases

    def test_deep_phases(self):
        phases = get_phases_for_profile(ScanProfile.DEEP)
        assert ScanPhase.ACTIVE_PROBES in phases
        assert ScanPhase.INFRASTRUCTURE in phases
        assert ScanPhase.ADVERSARIAL not in phases

    def test_adversarial_phases(self):
        phases = get_phases_for_profile(ScanProfile.ADVERSARIAL)
        assert ScanPhase.ADVERSARIAL in phases
        assert len(phases) == 6  # All 6 phases

    def test_quick_plugins(self):
        plugins = get_plugins_for_profile(ScanProfile.QUICK)
        assert "header_analyzer" in plugins
        assert "xss_scanner" not in plugins
        assert len(plugins) == 1

    def test_core_plugins(self):
        plugins = get_plugins_for_profile(ScanProfile.CORE)
        assert "header_analyzer" in plugins
        assert "xss_scanner" in plugins
        assert "sqli_scanner" in plugins
        assert "csrf_detector" in plugins
        assert "dir_bruteforce" in plugins
        assert "port_scanner" not in plugins
        assert len(plugins) == 5

    def test_deep_plugins(self):
        plugins = get_plugins_for_profile(ScanProfile.DEEP)
        assert "port_scanner" in plugins
        assert "ssl_analyzer" in plugins
        assert "subdomain_discovery" in plugins
        assert "tech_fingerprint" in plugins
        assert "credential_checker" not in plugins
        assert len(plugins) == 9

    def test_adversarial_plugins(self):
        plugins = get_plugins_for_profile(ScanProfile.ADVERSARIAL)
        assert "credential_checker" in plugins
        assert "default_creds" in plugins
        assert "api_key_scanner" in plugins
        assert len(plugins) == 12  # All 12

    def test_profile_spec_descriptions(self):
        for p in ScanProfile:
            spec = get_profile_spec(p)
            assert spec.description_en
            assert spec.description_ar
            assert spec.estimated_minutes > 0


# =====================================================================
# 2. Backward Compatibility
# =====================================================================

class TestBackwardCompat:

    def test_standard_maps_to_core(self):
        assert resolve_profile("standard") == ScanProfile.CORE

    def test_deep_maps_to_deep(self):
        assert resolve_profile("deep") == ScanProfile.DEEP

    def test_empty_defaults_to_core(self):
        assert resolve_profile("") == ScanProfile.CORE
        assert resolve_profile(None) == ScanProfile.CORE

    def test_invalid_defaults_to_core(self):
        assert resolve_profile("unknown_profile") == ScanProfile.CORE

    def test_case_insensitive(self):
        assert resolve_profile("QUICK") == ScanProfile.QUICK
        assert resolve_profile("Core") == ScanProfile.CORE
        assert resolve_profile("ADVERSARIAL") == ScanProfile.ADVERSARIAL


# =====================================================================
# 3. Adversarial Safety Guard
# =====================================================================

class TestAdversarialSafety:

    def test_quick_no_consent_needed(self):
        ok, _ = validate_adversarial_consent(ScanProfile.QUICK)
        assert ok is True

    def test_core_no_consent_needed(self):
        ok, _ = validate_adversarial_consent(ScanProfile.CORE)
        assert ok is True

    def test_deep_no_consent_needed(self):
        ok, _ = validate_adversarial_consent(ScanProfile.DEEP)
        assert ok is True

    def test_adversarial_blocked_without_consent(self):
        ok, reason = validate_adversarial_consent(ScanProfile.ADVERSARIAL)
        assert ok is False
        assert "consent" in reason.lower()

    def test_adversarial_blocked_wrong_role(self):
        ok, reason = validate_adversarial_consent(
            ScanProfile.ADVERSARIAL, consent=True, user_role="viewer"
        )
        assert ok is False
        assert "role" in reason.lower()

    def test_adversarial_allowed_with_consent_and_role(self):
        ok, _ = validate_adversarial_consent(
            ScanProfile.ADVERSARIAL, consent=True, user_role="admin"
        )
        assert ok is True

    def test_adversarial_allowed_super_admin(self):
        ok, _ = validate_adversarial_consent(
            ScanProfile.ADVERSARIAL, consent=True, user_role="super_admin"
        )
        assert ok is True


# =====================================================================
# 4. Unified Scan Engine
# =====================================================================

class TestUnifiedScanEngine:

    def setup_method(self):
        global_kill.clear()

    def test_quick_scan_runs_baseline_only(self):
        engine = UnifiedScanEngine()
        result = engine.run(
            target="http://example.com",
            profile=ScanProfile.QUICK,
            config={
                "header_analyzer": {
                    "_mock_headers": "HTTP/1.1 200 OK\r\nServer: nginx\r\n",
                },
            },
        )
        assert result.status == "completed"
        assert "baseline" in result.phases_executed
        assert "active_probes" not in result.phases_executed
        assert "infrastructure" not in result.phases_executed
        assert "adversarial" not in result.phases_executed

    def test_core_scan_includes_probes(self):
        engine = UnifiedScanEngine()
        result = engine.run(
            target="http://example.com",
            profile=ScanProfile.CORE,
            config={
                "header_analyzer": {"_mock_headers": "HTTP/1.1 200 OK\r\n"},
                "xss_scanner": {"_mock_responses": {}},
                "sqli_scanner": {"_mock_responses": {}},
                "csrf_detector": {"_mock_response": ""},
                "dir_bruteforce": {"_mock_responses": {}},
            },
        )
        assert "active_probes" in result.phases_executed
        assert "infrastructure" not in result.phases_executed

    def test_deep_scan_includes_infra(self):
        engine = UnifiedScanEngine()
        result = engine.run(
            target="http://example.com",
            profile=ScanProfile.DEEP,
            config={
                "header_analyzer": {"_mock_headers": "HTTP/1.1 200 OK\r\n"},
                "xss_scanner": {"_mock_responses": {}},
                "sqli_scanner": {"_mock_responses": {}},
                "csrf_detector": {"_mock_response": ""},
                "dir_bruteforce": {"_mock_responses": {}},
                "port_scanner": {"_mock_output": ""},
                "ssl_analyzer": {"_mock_output": ""},
                "subdomain_discovery": {"_mock_ct_response": "", "_mock_dns_responses": {}},
                "tech_fingerprint": {"_mock_headers": "", "_mock_body": ""},
            },
        )
        assert "infrastructure" in result.phases_executed
        assert "adversarial" not in result.phases_executed

    def test_adversarial_blocked_without_consent(self):
        engine = UnifiedScanEngine()
        result = engine.run(
            target="http://example.com",
            profile=ScanProfile.ADVERSARIAL,
            adversarial_consent=False,
        )
        assert result.status == "blocked"
        assert len(result.errors) >= 1
        assert "consent" in result.errors[0].lower()

    def test_adversarial_runs_with_consent(self):
        engine = UnifiedScanEngine()
        result = engine.run(
            target="http://example.com",
            profile=ScanProfile.ADVERSARIAL,
            adversarial_consent=True,
            user_role="admin",
            config={
                "header_analyzer": {"_mock_headers": "HTTP/1.1 200 OK\r\n"},
                "xss_scanner": {"_mock_responses": {}},
                "sqli_scanner": {"_mock_responses": {}},
                "csrf_detector": {"_mock_response": ""},
                "dir_bruteforce": {"_mock_responses": {}},
                "port_scanner": {"_mock_output": ""},
                "ssl_analyzer": {"_mock_output": ""},
                "subdomain_discovery": {"_mock_ct_response": "", "_mock_dns_responses": {}},
                "tech_fingerprint": {"_mock_headers": "", "_mock_body": ""},
                "credential_checker": {
                    "_login_paths": ["/login"],
                    "_usernames": ["admin"],
                    "_passwords": ["admin"],
                    "_mock_responses": {"/login_admin_admin": {"status": 401, "body": "No"}},
                },
                "default_creds": {
                    "_cred_list": [{"service": "Test", "path": "/", "username": "a", "password": "b", "severity": "High"}],
                    "_mock_responses": {"Test_a_b": {"status": 401}},
                },
                "api_key_scanner": {
                    "_scan_paths": ["/.env"],
                    "_mock_responses": {"/.env": "DEBUG=true"},
                },
            },
        )
        assert result.status == "completed"
        assert "adversarial" in result.phases_executed

    def test_phase_callbacks_called(self):
        phases_started = []
        phases_ended = []

        def on_start(phase, target):
            phases_started.append(phase)

        def on_end(phase, target, findings):
            phases_ended.append(phase)

        engine = UnifiedScanEngine(
            on_phase_start=on_start,
            on_phase_end=on_end,
        )
        engine.run(
            target="http://example.com",
            profile=ScanProfile.QUICK,
            config={"header_analyzer": {"_mock_headers": "HTTP/1.1 200 OK\r\n"}},
        )
        assert "discovery" in phases_started
        assert "baseline" in phases_started

    def test_report_contract_generation(self):
        engine = UnifiedScanEngine()
        result = engine.run(
            target="http://example.com",
            profile=ScanProfile.QUICK,
            config={
                "header_analyzer": {
                    "_mock_headers": "HTTP/1.1 200 OK\r\nServer: nginx\r\n",
                },
            },
        )
        contract = result.to_report_contract(scan_id="test-scan")
        assert contract["contract_version"] == "cg.contract.scan.v2"
        assert contract["metadata"]["target"] == "http://example.com"
        assert contract["metadata"]["scan_id"] == "test-scan"

    def test_risk_level_calculation(self):
        result = UnifiedScanResult("http://test.com", ScanProfile.CORE)
        assert result.risk_level == "Info"

        result.findings.append(
            RedTeamFinding(title="x", severity="High", finding_type="t", confidence="CONFIRMED")
        )
        assert result.risk_level == "High"

        result.findings.append(
            RedTeamFinding(title="y", severity="Critical", finding_type="t", confidence="CONFIRMED")
        )
        assert result.risk_level == "Critical"


# =====================================================================
# 5. All Previous Tests Still Valid
# =====================================================================

class TestExistingPluginsUnchanged:
    """Verify the 12 plugins still load correctly via the unified engine."""

    def test_registry_loads_all_12(self):
        from redteam.plugin_registry import PluginRegistry
        reg = PluginRegistry()
        count = reg.register_builtins()
        assert count == 12

    def test_profile_plugins_subset_of_registry(self):
        from redteam.plugin_registry import PluginRegistry
        reg = PluginRegistry()
        reg.register_builtins()
        all_names = {p.name() for p in reg.list_all()}

        for profile in ScanProfile:
            plugins = get_plugins_for_profile(profile)
            for pname in plugins:
                assert pname in all_names, f"{pname} not in registry"
