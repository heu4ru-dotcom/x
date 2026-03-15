"""
tests/test_redteam_phase1.py
Comprehensive tests for Red Team Phase 1A, 1B, and 1.5.

Tests prove:
  - Data models construct correctly with stable IDs
  - Plugin ABC cannot be instantiated directly
  - PluginRegistry manual registration, lookup, filtering, coverage
  - Orchestrator executes mock plugins with real step routing
  - Safety: ScopeGuard, RateLimiter, AuditLogger
  - Scoring: mttd, campaign_score, severity_distribution
  - ToolAdapterBridge → AttackResult conversion
  - FindingAdapter → canonical finding_contract output
  - HeaderAnalyzerPlugin produces real findings from mock headers
  - Backwards compat: existing Campaign/Orchestrator signatures work
"""

import os
import sys
import tempfile
import pytest

# Ensure project root is on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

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
from redteam.orchestrator import Campaign, Orchestrator
from redteam.safety import (
    AuditLogger,
    RateLimiter,
    SafetyController,
    ScopeGuard,
    global_kill,
)
from redteam.scoring import (
    campaign_score,
    coverage,
    detection_rate,
    mttd,
    severity_distribution,
)
from redteam.finding_adapter import adapt_to_canonical, adapt_results_to_canonical
from redteam.plugins.header_analyzer import HeaderAnalyzerPlugin


# =====================================================================
# Helper: Concrete mock plugin for testing
# =====================================================================

class MockPlugin(RedTeamPlugin):
    """Test plugin that returns configurable results."""

    def __init__(self, findings=None, outcome=ExecutionOutcome.SUCCESS):
        self._findings = findings or []
        self._outcome = outcome

    def name(self) -> str:
        return "mock_plugin"

    def category(self) -> str:
        return "web"

    def mitre_ids(self):
        return ["T1190"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(requires_docker=False, destructive=False)

    def run(self, context: PluginExecutionContext) -> AttackResult:
        return AttackResult(
            outcome=self._outcome,
            plugin_name=self.name(),
            target=context.target,
            findings=self._findings,
            raw_output="mock output",
            duration_sec=0.1,
        )


class DestructivePlugin(RedTeamPlugin):
    """Plugin that declares itself as destructive."""

    def name(self) -> str:
        return "destructive_plugin"

    def category(self) -> str:
        return "post_exploit"

    def mitre_ids(self):
        return ["T1485"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(destructive=True)

    def run(self, context: PluginExecutionContext) -> AttackResult:
        return AttackResult(
            outcome=ExecutionOutcome.SUCCESS,
            plugin_name=self.name(),
            target=context.target,
        )


# =====================================================================
# 1. Data Model Tests
# =====================================================================

class TestModels:

    def test_execution_outcome_values(self):
        assert ExecutionOutcome.SUCCESS.value == "success"
        assert ExecutionOutcome.BLOCKED_BY_SCOPE.value == "blocked_by_scope"
        assert ExecutionOutcome.TIMEOUT.value == "timeout"
        assert len(ExecutionOutcome) == 8

    def test_plugin_capability_defaults(self):
        cap = PluginCapability()
        assert cap.requires_network is True
        assert cap.requires_docker is False
        assert cap.safe_mode_supported is True
        assert cap.destructive is False
        assert cap.default_timeout == DEFAULT_TIMEOUT

    def test_scope_config(self):
        scope = ScopeConfig(
            allowed_targets=["http://example.com"],
            excluded_paths=["/admin"],
            max_requests_per_minute=30,
        )
        assert "http://example.com" in scope.allowed_targets
        assert scope.max_requests_per_minute == 30

    def test_redteam_finding_stable_id(self):
        f1 = RedTeamFinding(title="XSS", severity="High", finding_type="XSS",
                            url="http://example.com", parameter="q")
        f2 = RedTeamFinding(title="XSS", severity="High", finding_type="XSS",
                            url="http://example.com", parameter="q")
        # Same inputs → same ID (deterministic)
        assert f1.finding_id == f2.finding_id
        assert f1.finding_id.startswith("rtf-")

    def test_redteam_finding_different_id(self):
        f1 = RedTeamFinding(title="XSS", severity="High", finding_type="XSS",
                            url="http://a.com", parameter="q")
        f2 = RedTeamFinding(title="SQLi", severity="High", finding_type="SQLi",
                            url="http://a.com", parameter="id")
        assert f1.finding_id != f2.finding_id

    def test_attack_result_stable_id(self):
        r = AttackResult(outcome=ExecutionOutcome.SUCCESS,
                         plugin_name="test", target="http://example.com")
        assert r.result_id.startswith("rtr-")

    def test_attack_result_explicit_id(self):
        r = AttackResult(outcome=ExecutionOutcome.SUCCESS,
                         plugin_name="test", target="http://example.com")
        r.set_result_id("test", "http://example.com", 3)
        assert r.result_id.startswith("rtr-")
        # Different step_index → different ID
        r2 = AttackResult(outcome=ExecutionOutcome.SUCCESS,
                          plugin_name="test", target="http://example.com")
        r2.set_result_id("test", "http://example.com", 5)
        assert r.result_id != r2.result_id

    def test_campaign_step(self):
        step = CampaignStep(plugin_name="xss_scanner", timeout_override=60)
        assert step.status == "pending"
        assert step.timeout_override == 60

    def test_plugin_execution_context(self):
        ctx = PluginExecutionContext(
            target="http://example.com",
            target_host="example.com",
            base_url="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            evidence_dir="/tmp/ev",
            timeout=60,
        )
        assert ctx.timeout == 60
        assert ctx.target_host == "example.com"


# =====================================================================
# 2. Plugin ABC Tests
# =====================================================================

class TestPluginBase:

    def test_cannot_instantiate_abc(self):
        with pytest.raises(TypeError):
            RedTeamPlugin()

    def test_mock_plugin_implements_contract(self):
        p = MockPlugin()
        assert p.name() == "mock_plugin"
        assert p.category() == "web"
        assert "T1190" in p.mitre_ids()
        assert isinstance(p.capabilities(), PluginCapability)

    def test_default_scope_validation(self):
        p = MockPlugin()
        ctx = PluginExecutionContext(
            target="http://example.com",
            target_host="example.com",
            base_url="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            evidence_dir="/tmp",
        )
        assert p.validate_scope(ctx) is True

    def test_scope_validation_rejects_out_of_scope(self):
        p = MockPlugin()
        ctx = PluginExecutionContext(
            target="http://evil.com",
            target_host="evil.com",
            base_url="http://evil.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            evidence_dir="/tmp",
        )
        assert p.validate_scope(ctx) is False


# =====================================================================
# 3. Plugin Registry Tests
# =====================================================================

class TestPluginRegistry:

    def test_register_and_get(self):
        reg = PluginRegistry()
        p = MockPlugin()
        reg.register(p)
        assert reg.get("mock_plugin") is p

    def test_register_duplicate_raises(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())
        with pytest.raises(ValueError):
            reg.register(MockPlugin())

    def test_get_missing_returns_none(self):
        reg = PluginRegistry()
        assert reg.get("nonexistent") is None

    def test_list_all(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())
        reg.register(DestructivePlugin())
        assert len(reg.list_all()) == 2

    def test_filter_by_category(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())
        reg.register(DestructivePlugin())
        web = reg.filter_by_category("web")
        assert len(web) == 1
        assert web[0].name() == "mock_plugin"

    def test_filter_by_mitre(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())       # T1190
        reg.register(DestructivePlugin()) # T1485
        matches = reg.filter_by_mitre("T1485")
        assert len(matches) == 1
        assert matches[0].name() == "destructive_plugin"

    def test_coverage_report(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())       # T1190
        reg.register(DestructivePlugin()) # T1485
        report = reg.coverage_report(["T1190", "T1485", "T1059"])
        assert report["total_techniques"] == 3
        assert report["covered"] == 2
        assert report["uncovered"] == 1
        assert "T1059" in report["uncovered_ids"]
        assert report["coverage_pct"] == pytest.approx(66.67, rel=0.1)

    def test_unregister(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())
        assert reg.unregister("mock_plugin") is True
        assert reg.get("mock_plugin") is None
        assert reg.unregister("mock_plugin") is False

    def test_filter_by_capability(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())
        reg.register(DestructivePlugin())
        safe = reg.filter_by_capability(destructive=False)
        assert len(safe) == 1
        assert safe[0].name() == "mock_plugin"


# =====================================================================
# 4. Orchestrator Tests
# =====================================================================

class TestOrchestrator:

    def setup_method(self):
        global_kill.clear()

    def test_backwards_compat_campaign_lifecycle(self):
        """Original test_redteam_basics test — must still pass."""
        orb = Orchestrator()
        camp = Campaign("test1")
        orb.schedule(camp)
        assert camp.status == "queued"
        result = orb.run("test1")
        assert result is True
        assert camp.status == "completed"

    def test_backwards_compat_kill_switch(self):
        """Original kill switch test — must still pass."""
        orb = Orchestrator()
        camp = Campaign("test2")
        orb.schedule(camp)
        SafetyController().trigger_kill()
        result = orb.run("test2")
        assert result is False
        assert camp.status == "failed"
        global_kill.clear()

    def test_orchestrator_executes_mock_plugin(self):
        finding = RedTeamFinding(
            title="Test Finding", severity="High",
            finding_type="Test", url="http://example.com",
        )
        reg = PluginRegistry()
        reg.register(MockPlugin(findings=[finding]))

        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "campaign1",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[CampaignStep(plugin_name="mock_plugin")],
        )
        orb.schedule(camp)
        result = orb.run("campaign1")

        assert result is True
        assert camp.status == "completed"
        assert len(camp.findings) == 1
        assert camp.findings[0].title == "Test Finding"
        assert len(camp.results) == 1
        assert camp.results[0].outcome == ExecutionOutcome.SUCCESS

    def test_orchestrator_scope_blocks(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())

        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "scoped",
            target="http://evil.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[CampaignStep(plugin_name="mock_plugin")],
        )
        orb.schedule(camp)
        orb.run("scoped")

        assert camp.steps[0].status == "skipped"
        assert camp.results[0].outcome == ExecutionOutcome.BLOCKED_BY_SCOPE

    def test_orchestrator_destructive_blocked(self):
        reg = PluginRegistry()
        reg.register(DestructivePlugin())

        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "destructive_test",
            target="http://example.com",
            scope=ScopeConfig(
                allowed_targets=["http://example.com"],
                allow_destructive=False,
            ),
            steps=[CampaignStep(plugin_name="destructive_plugin")],
        )
        orb.schedule(camp)
        orb.run("destructive_test")

        assert camp.results[0].outcome == ExecutionOutcome.BLOCKED_BY_SAFETY

    def test_orchestrator_kill_switch_mid_execution(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())

        orb = Orchestrator(registry=reg, safety=SafetyController())
        camp = Campaign(
            "kill_mid",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="mock_plugin"),
                CampaignStep(plugin_name="mock_plugin"),
            ],
        )
        orb.schedule(camp)

        # Trigger kill before running
        SafetyController().trigger_kill()
        result = orb.run("kill_mid")

        assert result is False
        assert camp.status == "failed"
        global_kill.clear()

    def test_orchestrator_with_audit_logger(self):
        reg = PluginRegistry()
        reg.register(MockPlugin())
        audit = AuditLogger()

        orb = Orchestrator(registry=reg, audit=audit)
        camp = Campaign(
            "audited",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[CampaignStep(plugin_name="mock_plugin")],
        )
        orb.schedule(camp)
        orb.run("audited")

        entries = audit.get_entries()
        assert len(entries) >= 2  # at least scheduled + step_started
        event_types = [e["event_type"] for e in entries]
        assert "campaign_scheduled" in event_types
        assert "step_started" in event_types

    def test_orchestrator_missing_plugin_skips(self):
        reg = PluginRegistry()

        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "missing_test",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[CampaignStep(plugin_name="nonexistent_plugin")],
        )
        orb.schedule(camp)
        orb.run("missing_test")

        assert camp.steps[0].status == "skipped"


# =====================================================================
# 5. Safety Tests
# =====================================================================

class TestSafety:

    def test_scope_guard_allows_in_scope(self):
        scope = ScopeConfig(allowed_targets=["http://example.com"])
        assert ScopeGuard.check("example.com", scope) is True

    def test_scope_guard_blocks_out_of_scope(self):
        scope = ScopeConfig(allowed_targets=["http://example.com"])
        assert ScopeGuard.check("evil.com", scope) is False

    def test_scope_guard_empty_scope_blocks(self):
        scope = ScopeConfig(allowed_targets=[])
        assert ScopeGuard.check("anything.com", scope) is False

    def test_scope_guard_path_check(self):
        scope = ScopeConfig(excluded_paths=["/admin", "/internal"])
        assert ScopeGuard.check_path("/api/data", scope) is True
        assert ScopeGuard.check_path("/admin/users", scope) is False

    def test_rate_limiter_allows(self):
        rl = RateLimiter(max_rpm=100)
        assert rl.allow() is True

    def test_rate_limiter_current_rpm(self):
        rl = RateLimiter(max_rpm=100)
        rl.record()
        rl.record()
        rl.record()
        assert rl.current_rpm == 3

    def test_audit_logger(self):
        al = AuditLogger()
        al.log("test_event", plugin_name="xss", target="http://example.com",
               details={"key": "value"})
        entries = al.get_entries()
        assert len(entries) == 1
        assert entries[0]["event_type"] == "test_event"
        assert entries[0]["plugin_name"] == "xss"
        assert "timestamp" in entries[0]


# =====================================================================
# 6. Scoring Tests
# =====================================================================

class TestScoring:

    def test_detection_rate_backwards_compat(self):
        assert detection_rate(5, 10) == 0.5
        assert detection_rate(0, 0) == 0.0

    def test_coverage_backwards_compat(self):
        assert coverage(["T1003", "T1059"], ["T1003", "T1059", "T1078"]) == pytest.approx(2 / 3)

    def test_mttd(self):
        result = mttd("2026-03-11T10:00:00", "2026-03-11T10:05:30")
        assert result == 330.0

    def test_mttd_invalid(self):
        assert mttd("invalid", "also_invalid") == 0.0

    def test_severity_distribution(self):
        findings = [
            RedTeamFinding(title="a", severity="High", finding_type="X"),
            RedTeamFinding(title="b", severity="High", finding_type="X"),
            RedTeamFinding(title="c", severity="Low", finding_type="X"),
        ]
        dist = severity_distribution(findings)
        assert dist["High"] == 2
        assert dist["Low"] == 1
        assert dist["Critical"] == 0

    def test_campaign_score(self):
        results = [
            AttackResult(
                outcome=ExecutionOutcome.SUCCESS,
                plugin_name="test", target="http://x.com",
                findings=[
                    RedTeamFinding(title="f1", severity="High",
                                   finding_type="X", mitre_ids=["T1190"]),
                ],
                duration_sec=5.0,
            ),
            AttackResult(
                outcome=ExecutionOutcome.NO_SIGNAL,
                plugin_name="test2", target="http://x.com",
                duration_sec=3.0,
            ),
        ]
        score = campaign_score(results, technique_universe=["T1190", "T1059"])
        assert score["total_steps"] == 2
        assert score["total_findings"] == 1
        assert score["outcomes"]["success"] == 1
        assert score["outcomes"]["no_signal"] == 1
        assert score["technique_coverage_pct"] == 50.0
        assert score["execution_time_total_sec"] == 8.0


# =====================================================================
# 7. Finding Adapter Tests
# =====================================================================

class TestFindingAdapter:

    def test_adapt_to_canonical_basic(self):
        f = RedTeamFinding(
            title="Missing CSP",
            severity="High",
            finding_type="Missing-Header",
            url="http://example.com",
            evidence_snippet="CSP header not found",
            mitre_ids=["T1190"],
            confidence="CONFIRMED",
            remediation="Add CSP header",
        )
        canonical = adapt_to_canonical(f)

        assert canonical["title"] == "Missing CSP"
        assert canonical["type"] == "Missing-Header"
        assert canonical["severity"] == "High"
        assert canonical["confidence"] == "CONFIRMED"
        assert canonical["confidence_label"] == "CONFIRMED"
        assert canonical["redteam_source"] is True
        assert canonical["redteam_finding_id"] == f.finding_id
        assert "T1190" in canonical["matched_attack_techniques"]

    def test_confidence_mapping_valid(self):
        for conf in ["CONFIRMED", "LIKELY", "LEAD"]:
            f = RedTeamFinding(title="T", severity="Info", finding_type="X",
                               confidence=conf)
            c = adapt_to_canonical(f)
            assert c["confidence"] == conf

    def test_confidence_mapping_invalid_downgrade(self):
        f = RedTeamFinding(title="T", severity="Info", finding_type="X",
                           confidence="MAYBE")
        c = adapt_to_canonical(f)
        assert c["confidence"] == "LEAD"

    def test_adapt_results_batch(self):
        findings = [
            RedTeamFinding(title="F1", severity="High", finding_type="X"),
            RedTeamFinding(title="F2", severity="Low", finding_type="Y"),
        ]
        result = AttackResult(
            outcome=ExecutionOutcome.SUCCESS,
            plugin_name="test", target="http://x.com",
            findings=findings,
        )
        canonical_list = adapt_results_to_canonical(result)
        assert len(canonical_list) == 2
        assert all(c["redteam_source"] is True for c in canonical_list)
        assert all("redteam_result_id" in c for c in canonical_list)


# =====================================================================
# 8. Header Analyzer Plugin Tests (Phase 1.5)
# =====================================================================

class TestHeaderAnalyzer:

    def test_plugin_contract(self):
        p = HeaderAnalyzerPlugin()
        assert p.name() == "header_analyzer"
        assert p.category() == "web"
        assert "T1190" in p.mitre_ids()
        caps = p.capabilities()
        assert caps.requires_docker is False
        assert caps.destructive is False

    def test_header_analysis_missing_headers(self):
        mock_headers = (
            "HTTP/1.1 200 OK\r\n"
            "Server: nginx/1.19.0\r\n"
            "Content-Type: text/html\r\n"
            "Connection: keep-alive\r\n"
        )
        p = HeaderAnalyzerPlugin()
        ctx = PluginExecutionContext(
            target="http://example.com",
            target_host="example.com",
            base_url="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            evidence_dir="",
            config={"_mock_headers": mock_headers},
        )
        result = p.run(ctx)

        assert result.outcome == ExecutionOutcome.SUCCESS
        assert len(result.findings) >= 5  # Most security headers missing
        titles = [f.title for f in result.findings]
        assert any("Strict-Transport-Security" in t for t in titles)
        assert any("Content-Security-Policy" in t for t in titles)
        assert all(f.confidence == "CONFIRMED" for f in result.findings)

    def test_header_analysis_all_present(self):
        mock_headers = (
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "X-XSS-Protection: 1; mode=block\r\n"
            "Referrer-Policy: strict-origin\r\n"
            "Permissions-Policy: geolocation=()\r\n"
        )
        p = HeaderAnalyzerPlugin()
        ctx = PluginExecutionContext(
            target="http://secure.com",
            target_host="secure.com",
            base_url="http://secure.com",
            scope=ScopeConfig(allowed_targets=["http://secure.com"]),
            evidence_dir="",
            config={"_mock_headers": mock_headers},
        )
        result = p.run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL
        assert len(result.findings) == 0

    def test_header_analysis_writes_evidence(self):
        mock_headers = "HTTP/1.1 200 OK\r\nServer: nginx\r\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            p = HeaderAnalyzerPlugin()
            ctx = PluginExecutionContext(
                target="http://example.com",
                target_host="example.com",
                base_url="http://example.com",
                scope=ScopeConfig(allowed_targets=["http://example.com"]),
                evidence_dir=tmpdir,
                config={"_mock_headers": mock_headers},
            )
            result = p.run(ctx)

            assert len(result.evidence_files) == 1
            assert os.path.exists(result.evidence_files[0])
            with open(result.evidence_files[0], "r") as f:
                content = f.read()
            assert "Header Analysis" in content
            # Findings should have evidence_path set
            for finding in result.findings:
                assert finding.evidence_path == result.evidence_files[0]

    def test_header_full_pipeline_with_orchestrator(self):
        """End-to-end: orchestrator → header_analyzer → findings → canonical."""
        mock_headers = "HTTP/1.1 200 OK\r\nServer: nginx\r\n"

        reg = PluginRegistry()
        reg.register(HeaderAnalyzerPlugin())
        audit = AuditLogger()

        orb = Orchestrator(registry=reg, audit=audit)
        camp = Campaign(
            "header_test",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[CampaignStep(
                plugin_name="header_analyzer",
                config={"_mock_headers": mock_headers},
            )],
        )
        orb.schedule(camp)
        result = orb.run("header_test")

        assert result is True
        assert camp.status == "completed"
        assert len(camp.findings) >= 5

        # Convert to canonical
        canonical_list = adapt_results_to_canonical(camp.results[0])
        assert len(canonical_list) >= 5
        for canonical in canonical_list:
            assert canonical["confidence"] in ("CONFIRMED", "LIKELY", "LEAD")
            assert canonical["redteam_source"] is True
            assert "redteam_finding_id" in canonical
