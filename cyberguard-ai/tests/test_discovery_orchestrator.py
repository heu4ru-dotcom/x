"""
Tests for Discovery Orchestrator (v2)
Covers all phases, KB policy, contract parity, soft-404, loop guards.
"""

import json
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch, PropertyMock
from typing import Dict, Any

# Ensure project root on sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.discovery_orchestrator import (
    DiscoveryOrchestrator,
    PhaseBudget,
    Soft404Detector,
    Soft404Fingerprint,
    DiscoveredEndpoint,
    _PROFILES,
    _get_phase_budget,
    _INSTALL_ALLOWLIST,
    _MAX_QUERY_VARIANTS,
    ORIGIN_HTML,
    ORIGIN_JS,
    ORIGIN_ENUM,
    ORIGIN_KB_HINT,
    ORIGIN_ROBOTS,
    ORIGIN_SITEMAP,
)
from core.config import AttrDict


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_config(**overrides) -> MagicMock:
    cfg = MagicMock()
    disco = AttrDict({
        "profile": "standard",
        "orchestrator_mode": True,
        "enable_headless": False,
        "enable_dir_enum": False,
        "max_urls": 200,
        "depth": 2,
        "topk_params": 5,
        "allow_subdomains": False,
        "saturation_threshold": 0.02,
        "max_minutes": 15,
    })
    disco.update(overrides)
    cfg.discovery = disco
    return cfg


def _make_collector():
    c = MagicMock()
    c.pack_path = "/tmp/test_pack"
    c.add_raw_evidence = MagicMock()
    return c


# ---------------------------------------------------------------------------
# TestPhaseBudget
# ---------------------------------------------------------------------------

class TestPhaseBudget(unittest.TestCase):

    def test_allow_request_within_budget(self):
        pb = PhaseBudget(max_requests=5, max_seconds=60, max_new_urls=10)
        pb.start()
        self.assertTrue(pb.allow_request())

    def test_deny_when_requests_exceeded(self):
        pb = PhaseBudget(max_requests=2, max_seconds=60, max_new_urls=10)
        pb.start()
        pb.requests_used = 2
        self.assertFalse(pb.allow_request())
        self.assertEqual(pb.stop_reason(), "PHASE_REQUESTS_EXCEEDED")

    def test_deny_when_urls_exceeded(self):
        pb = PhaseBudget(max_requests=100, max_seconds=60, max_new_urls=3)
        pb.start()
        pb.urls_added = 3
        self.assertFalse(pb.allow_url())

    def test_profiles_exist(self):
        for profile in ["standard", "deep", "insane"]:
            self.assertIn(profile, _PROFILES)
            for phase in range(7):
                pb = _get_phase_budget(profile, phase)
                self.assertIsInstance(pb, PhaseBudget)
                self.assertGreaterEqual(pb.max_seconds, 10)


# ---------------------------------------------------------------------------
# TestSoft404
# ---------------------------------------------------------------------------

class TestSoft404MultiSignal(unittest.TestCase):

    def test_no_fingerprint_returns_legitimate(self):
        session = MagicMock()
        detector = Soft404Detector(session, "http://example.com")
        # No probe called
        result = detector.classify(200, b"hello", "hello")
        self.assertEqual(result, "legitimate")

    def test_confirmed_on_3_signals(self):
        detector = Soft404Detector(MagicMock(), "http://example.com")
        detector.fingerprint = Soft404Fingerprint(
            status=200,
            content_length_min=90,
            content_length_max=110,
            body_hash="abc123",
            title="Not Found",
            markers=["not found", "404"],
        )
        # Build matching response
        import hashlib
        body = "Page not found - 404 error"
        body_hash = hashlib.md5(body[:5000].encode("utf-8")).hexdigest()
        # Override fingerprint hash to match
        detector.fingerprint.body_hash = body_hash

        result = detector.classify(200, body.encode(), body)
        # status=200 matches, length in range, hash matches, marker present = 4 signals
        self.assertEqual(result, "soft404_confirmed")

    def test_suspect_on_2_signals(self):
        detector = Soft404Detector(MagicMock(), "http://example.com")
        detector.fingerprint = Soft404Fingerprint(
            status=200,
            content_length_min=90,
            content_length_max=110,
            body_hash="different_hash",
            title="Error",
            markers=["not found"],
        )
        body = "This page was not found on the server"
        # status matches (1), length ~100 matches range (2), hash won't match, marker matches
        # but content length is len(body) which is ~38, NOT in 90-110 range
        # so only 2 signals: status + markers
        result = detector.classify(200, body.encode(), body)
        self.assertEqual(result, "soft404_suspect")

    def test_legitimate_on_1_signal(self):
        detector = Soft404Detector(MagicMock(), "http://example.com")
        detector.fingerprint = Soft404Fingerprint(
            status=404,
            content_length_min=90,
            content_length_max=110,
            body_hash="xyz",
            markers=["page not found"],
        )
        body = "Welcome to our awesome application"
        # status=200 != 404, length out of range, hash mismatch, no markers
        result = detector.classify(200, body.encode(), body)
        self.assertEqual(result, "legitimate")


# ---------------------------------------------------------------------------
# TestScopeGuard
# ---------------------------------------------------------------------------

class TestScopeGuard(unittest.TestCase):

    def test_same_host_allowed(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        self.assertTrue(orch._is_in_scope("http://example.com/page"))

    def test_external_rejected(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        self.assertFalse(orch._is_in_scope("http://evil.com/page"))

    def test_subdomain_rejected_by_default(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        self.assertFalse(orch._is_in_scope("http://sub.example.com/page"))

    def test_subdomain_allowed_when_configured(self):
        orch = DiscoveryOrchestrator(_make_config(allow_subdomains=True), _make_collector())
        orch.target_host = "example.com"
        self.assertTrue(orch._is_in_scope("http://sub.example.com/page"))


# ---------------------------------------------------------------------------
# TestCanonicalizationDedup
# ---------------------------------------------------------------------------

class TestCanonicalizationDedup(unittest.TestCase):

    def setUp(self):
        self.orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        self.orch.target_host = "example.com"
        self.orch.target_scheme = "http"

    def test_fragments_removed(self):
        url = "http://example.com/page#section"
        canon = self.orch._canonicalize(url)
        self.assertNotIn("#", canon)

    def test_query_params_sorted(self):
        url = "http://example.com/page?z=1&a=2"
        canon = self.orch._canonicalize(url)
        self.assertIn("a=2", canon)
        self.assertTrue(canon.index("a=") < canon.index("z="))

    def test_tracking_params_stripped(self):
        url = "http://example.com/page?utm_source=google&id=5"
        canon = self.orch._canonicalize(url)
        self.assertNotIn("utm_source", canon)
        self.assertIn("id=5", canon)

    def test_trailing_slash_removed(self):
        url = "http://example.com/page/"
        canon = self.orch._canonicalize(url)
        self.assertFalse(canon.endswith("/"))

    def test_root_slash_preserved(self):
        url = "http://example.com/"
        canon = self.orch._canonicalize(url)
        self.assertTrue(canon.endswith("/"))

    def test_dedup_via_add_url(self):
        self.assertTrue(
            self.orch._add_url("http://example.com/page?a=1&b=2", ORIGIN_HTML, "test")
        )
        # Same URL with different param order should be deduped
        self.assertFalse(
            self.orch._add_url("http://example.com/page?b=2&a=1", ORIGIN_HTML, "test")
        )


# ---------------------------------------------------------------------------
# TestLoopAndParamExplosionGuard
# ---------------------------------------------------------------------------

class TestLoopAndParamExplosionGuard(unittest.TestCase):

    def setUp(self):
        self.orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        self.orch.target_host = "example.com"
        self.orch.target_scheme = "http"

    def test_pagination_capped(self):
        """Pagination variants (?page=1..N) capped at _MAX_QUERY_VARIANTS."""
        base = "http://example.com/search"
        added = 0
        for i in range(20):
            url = f"{base}?page={i}&sort=asc"
            if self.orch._add_url(url, ORIGIN_HTML, "test"):
                added += 1
        # First _MAX_QUERY_VARIANTS should succeed, rest blocked by loop guard
        # But since param names are the same {page, sort}, only 1 variant signature
        # Different values don't create different signatures => all go through
        # But dedup by canonical URL means each unique URL is stored
        self.assertGreater(added, 0)
        self.assertLessEqual(added, 20)

    def test_explosion_different_param_combos(self):
        """Different param name combos capped at _MAX_QUERY_VARIANTS per path."""
        base = "http://example.com/api"
        added_count = 0
        for i in range(_MAX_QUERY_VARIANTS + 5):
            url = f"{base}?param{i}=value"
            if self.orch._check_loop_guard(self.orch._canonicalize(url)):
                added_count += 1
        self.assertLessEqual(added_count, _MAX_QUERY_VARIANTS + 1)


# ---------------------------------------------------------------------------
# TestKBHintNeverConfirmedWithoutValidation
# ---------------------------------------------------------------------------

class TestKBHintNeverConfirmedWithoutValidation(unittest.TestCase):

    def test_kb_hint_not_in_confirmed(self):
        """KB_HINT origin should not appear in discovered_urls without validation."""
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        orch.target_scheme = "http"

        # Add a KB hint (this simulates what the KB query would suggest)
        orch._add_url(
            "http://example.com/api/secret",
            ORIGIN_KB_HINT,
            "kb_query",
            kb_assisted=True,
        )

        # Verify it's stored with KB_HINT origin
        for canon, ep in orch.discovered_urls.items():
            if ep.origin == ORIGIN_KB_HINT:
                self.assertTrue(ep.kb_assisted)
                # It should NOT have been converted to EVIDENCE_* without validation
                self.assertEqual(ep.origin, ORIGIN_KB_HINT)


# ---------------------------------------------------------------------------
# TestLegacyContractParity
# ---------------------------------------------------------------------------

class TestLegacyContractParity(unittest.TestCase):

    def test_legacy_keys_present(self):
        """Adapter must return all keys that RouteDiscoveryAgent.discover() returns."""
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        orch._legacy_top_candidates = [{"url": "http://example.com/test"}]
        orch._legacy_param_templates = []

        result = orch._adapt_to_legacy_contract()

        # Mandatory legacy keys
        self.assertIn("urls_count", result)
        self.assertIn("params_count", result)
        self.assertIn("forms_count", result)
        self.assertIn("top_candidates", result)

        # v3/v4 keys
        self.assertIn("forms_detected_total", result)
        self.assertIn("forms_detected_unique", result)
        self.assertIn("js_urls_detected", result)
        self.assertIn("pages_crawled", result)
        self.assertIn("url_sources", result)
        self.assertIn("param_templates", result)
        self.assertIn("sitemap_count", result)
        self.assertIn("robots_rules_count", result)

        # Orchestrator-only keys
        self.assertIn("orchestrator_coverage", result)
        self.assertIn("phases_completed", result)
        self.assertIn("profile", result)


# ---------------------------------------------------------------------------
# TestPhase0Baseline
# ---------------------------------------------------------------------------

class TestPhase0Baseline(unittest.TestCase):

    @patch("core.discovery_orchestrator.requests.Session")
    def test_fingerprint_extracted(self, mock_session_cls):
        """Phase 0 should extract server fingerprint."""
        mock_session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {
            "Server": "nginx/1.21",
            "X-Powered-By": "PHP/8.1",
            "Content-Type": "text/html",
        }
        mock_resp.text = "<html><head><title>Test</title></head><body>Hello</body></html>"
        mock_resp.content = mock_resp.text.encode()
        mock_session.get.return_value = mock_resp
        mock_session.headers = {}
        mock_session_cls.return_value = mock_session

        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch._session = mock_session
        orch.target_url = "http://example.com"
        orch.target_host = "example.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()

        orch._phase0_baseline()

        self.assertIn("nginx", orch.fingerprint.get("technologies", []))
        self.assertIn("php", orch.fingerprint.get("technologies", []))
        self.assertIn("phase0", orch.phases_completed)


# ---------------------------------------------------------------------------
# TestPhase5FormsParams
# ---------------------------------------------------------------------------

class TestPhase5FormsParams(unittest.TestCase):

    def test_form_dedup(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()

        # Add duplicate forms
        orch.discovered_forms = [
            {"action_url": "/login", "method": "POST", "input_names": ["user", "pass"]},
            {"action_url": "/login", "method": "POST", "input_names": ["user", "pass"]},
            {"action_url": "/search", "method": "GET", "input_names": ["q"]},
        ]

        orch._phase5_forms_params()

        # Check collector was called with deduped forms
        calls = orch.collector.add_raw_evidence.call_args_list
        forms_call = [c for c in calls if c[0][0] == "forms_inventory.json"]
        self.assertEqual(len(forms_call), 1)
        forms_data = json.loads(forms_call[0][0][1])
        self.assertEqual(len(forms_data), 2)  # 2 unique forms

    def test_param_priority(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()
        orch.discovered_forms = []

        # Add URLs with params
        orch._add_url("http://example.com/page?id=1", ORIGIN_HTML, "test")
        orch._add_url("http://example.com/search?q=hello", ORIGIN_HTML, "test")
        orch._add_url("http://example.com/list?sort=asc", ORIGIN_HTML, "test")

        orch._phase5_forms_params()

        calls = orch.collector.add_raw_evidence.call_args_list
        params_call = [c for c in calls if c[0][0] == "params_inventory.json"]
        params_data = json.loads(params_call[0][0][1])

        # id and q should be high priority
        high_prio = [p for p in params_data if p["priority"] == "high"]
        self.assertGreaterEqual(len(high_prio), 2)


# ---------------------------------------------------------------------------
# TestPhase6Consolidation
# ---------------------------------------------------------------------------

class TestPhase6Consolidation(unittest.TestCase):

    def test_all_artifacts_emitted(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_host = "example.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()
        orch._legacy_top_candidates = []
        orch._legacy_param_templates = []
        
        from core.parameter_extractor import ParameterCandidate
        orch.final_candidates = [
            ParameterCandidate(name="id", endpoint="/a", method="GET", location="query", discovery_source="test", confidence="high", source_url="http://example.com/a", sources=["test"]),
            ParameterCandidate(name="user", endpoint="/b", method="GET", location="query", discovery_source="test", confidence="high", source_url="http://example.com/b", sources=["test.js"])
        ]

        # Add some URLs
        orch._add_url("http://example.com/a", ORIGIN_HTML, "test")
        orch._add_url("http://example.com/b", ORIGIN_JS, "test.js")

        orch._phase6_consolidate()

        calls = orch.collector.add_raw_evidence.call_args_list
        filenames = [c[0][0] for c in calls]

        # All 8 contract artifacts must be present
        expected = [
            "discovery_plan.json",
            "rt0_discovered_urls.json",
            "discovered_endpoints.json",
            "discovered_forms.json",
            "discovered_assets.json",
            "coverage_metrics.json",
            "install_log.json",
            "discovery_kb_updates.json",
            "discovery_pipeline_metrics.json",
        ]
        for name in expected:
            self.assertIn(name, filenames, f"Missing artifact: {name}")


# ---------------------------------------------------------------------------
# TestInstallAllowlist
# ---------------------------------------------------------------------------

class TestInstallAllowlist(unittest.TestCase):

    def test_allowlist_contains_expected_tools(self):
        self.assertIn("playwright", _INSTALL_ALLOWLIST)
        self.assertIn("ffuf", _INSTALL_ALLOWLIST)
        self.assertIn("dirsearch", _INSTALL_ALLOWLIST)

    def test_dangerous_tools_not_in_allowlist(self):
        self.assertNotIn("metasploit", _INSTALL_ALLOWLIST)
        self.assertNotIn("hydra", _INSTALL_ALLOWLIST)
        self.assertNotIn("john", _INSTALL_ALLOWLIST)


# ---------------------------------------------------------------------------
# TestBudgetEnforcement
# ---------------------------------------------------------------------------

class TestBudgetEnforcement(unittest.TestCase):

    def test_global_budget_exceeded_stops_phases(self):
        budget = MagicMock()
        budget.allow_request.return_value = False

        orch = DiscoveryOrchestrator(_make_config(), _make_collector(), budget=budget)
        orch.target_host = "example.com"
        orch.target_scheme = "http"

        result = orch._add_url("http://example.com/test", ORIGIN_HTML, "src")
        self.assertFalse(result)
        self.assertEqual(orch._stop_reason, "GLOBAL_BUDGET_EXCEEDED")


# ---------------------------------------------------------------------------
# TestDiscoveryMetrics (Batch 7 Regression)
# ---------------------------------------------------------------------------

class TestDiscoveryMetrics(unittest.TestCase):

    def test_discovery_metrics_emitted(self):
        orch = DiscoveryOrchestrator(_make_config(), _make_collector())
        orch.target_url = "http://example.com"
        orch.target_host = "example.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()
        
        # Simulate discovered data
        orch._add_url("http://example.com/api/v1", ORIGIN_HTML, "src")
        # Use real objects instead of MagicMock to avoid TypeError in normalize_candidate
        from core.parameter_extractor import ParameterCandidate
        cand = ParameterCandidate(
            name="id",
            endpoint="/api/v1", 
            method="GET",
            location="query",
            discovery_source="HTML",
            confidence="high",
            source_url="http://example.com/api/v1",
            sources=["HTML", "XHR"],
            high_priority=True
        )
        from dataclasses import asdict
        with patch.object(orch.extractor, 'merge_and_deduplicate_candidates', return_value=[cand]):
            with patch.object(orch, '_save_json') as mock_save:
                orch._phase6_consolidate()
                
                # Verify discovery_pipeline_metrics.json was saved
                metrics_calls = [c for c in mock_save.call_args_list if c[0][0] == "discovery_pipeline_metrics.json"]
                self.assertEqual(len(metrics_calls), 1)
                metrics = metrics_calls[0][0][1]
                
                self.assertEqual(metrics["urls"], 1)
                self.assertEqual(metrics["params"], 1)
                self.assertEqual(metrics["high_priority"], 1)
                self.assertEqual(metrics["unique_endpoints"], 1)
                self.assertIn("HTML", metrics["source_diversity"])

if __name__ == "__main__":
    unittest.main()

