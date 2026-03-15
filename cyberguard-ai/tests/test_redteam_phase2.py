"""
tests/test_redteam_phase2.py
Tests for Phase 2 — Web Attack Plugins and Auto-Discovery.

Tests prove:
  - XSS scanner detects reflected XSS payloads
  - CSRF detector finds missing tokens and SameSite cookies
  - Directory brute-force discovers sensitive paths
  - SQLi scanner detects database error patterns
  - Auto-discovery loads all plugins from directory
  - Full campaign with multiple plugins via orchestrator
  - Coverage report with all plugins registered
"""

import os
import sys
import tempfile
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from redteam.models import (
    AttackResult,
    CampaignStep,
    ExecutionOutcome,
    PluginCapability,
    PluginExecutionContext,
    RedTeamFinding,
    ScopeConfig,
)
from redteam.plugin_registry import PluginRegistry
from redteam.orchestrator import Campaign, Orchestrator
from redteam.safety import AuditLogger, SafetyController, global_kill
from redteam.scoring import campaign_score
from redteam.finding_adapter import adapt_results_to_canonical

from redteam.plugins.xss_scanner import XSSScannerPlugin
from redteam.plugins.csrf_detector import CSRFDetectorPlugin
from redteam.plugins.dir_bruteforce import DirBruteforcePlugin
from redteam.plugins.sqli_scanner import SQLiScannerPlugin
from redteam.plugins.header_analyzer import HeaderAnalyzerPlugin


# =====================================================================
# Helper: Build execution context for testing
# =====================================================================

def _make_ctx(target="http://example.com", config=None):
    return PluginExecutionContext(
        target=target,
        target_host="example.com",
        base_url=target,
        scope=ScopeConfig(allowed_targets=[target]),
        evidence_dir="",
        config=config or {},
    )


# =====================================================================
# 1. XSS Scanner Tests
# =====================================================================

class TestXSSScanner:

    def test_plugin_contract(self):
        p = XSSScannerPlugin()
        assert p.name() == "xss_scanner"
        assert p.category() == "web"
        assert "T1059.007" in p.mitre_ids()
        assert p.capabilities().destructive is False

    def test_detects_reflected_xss(self):
        mock_responses = {
            "q_script_alert": '<html><body><script>alert("XSS")</script></body></html>',
        }
        ctx = _make_ctx(config={
            "_test_params": ["q"],
            "_mock_responses": mock_responses,
        })
        result = XSSScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert len(result.findings) >= 1
        assert any("XSS" in f.finding_type for f in result.findings)
        assert result.findings[0].confidence == "LIKELY"

    def test_no_xss_found(self):
        mock_responses = {
            "q_script_alert": "<html><body>Safe page</body></html>",
            "q_img_onerror": "<html><body>Safe page</body></html>",
            "q_svg_onload": "<html><body>Safe page</body></html>",
            "q_event_handler": "<html><body>Safe page</body></html>",
            "q_javascript_uri": "<html><body>Safe page</body></html>",
            "q_template_literal": "<html><body>Safe page</body></html>",
        }
        ctx = _make_ctx(config={
            "_test_params": ["q"],
            "_mock_responses": mock_responses,
        })
        result = XSSScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL
        assert len(result.findings) == 0

    def test_writes_evidence_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_responses = {
                "q_img_onerror": '<img src=x onerror=alert(1)>',
            }
            ctx = PluginExecutionContext(
                target="http://example.com",
                target_host="example.com",
                base_url="http://example.com",
                scope=ScopeConfig(allowed_targets=["http://example.com"]),
                evidence_dir=tmpdir,
                config={"_test_params": ["q"], "_mock_responses": mock_responses},
            )
            result = XSSScannerPlugin().run(ctx)
            assert len(result.evidence_files) == 1
            assert os.path.exists(result.evidence_files[0])

    def test_multiple_params_multiple_payloads(self):
        mock_responses = {
            "q_script_alert": '<script>alert("XSS")</script>',
            "search_svg_onload": '<svg onload=alert(1)>',
        }
        ctx = _make_ctx(config={
            "_test_params": ["q", "search"],
            "_mock_responses": mock_responses,
        })
        result = XSSScannerPlugin().run(ctx)
        assert len(result.findings) >= 2


# =====================================================================
# 2. CSRF Detector Tests
# =====================================================================

class TestCSRFDetector:

    def test_plugin_contract(self):
        p = CSRFDetectorPlugin()
        assert p.name() == "csrf_detector"
        assert p.category() == "web"
        assert "T1189" in p.mitre_ids()

    def test_detects_missing_csrf_token(self):
        mock_responses = {
            "/login": (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html\r\n\r\n"
                '<html><body>'
                '<form method="POST" action="/login">'
                '<input type="text" name="username">'
                '<input type="password" name="password">'
                '<button type="submit">Login</button>'
                '</form>'
                '</body></html>'
            ),
        }
        ctx = _make_ctx(config={
            "_test_paths": ["/login"],
            "_mock_responses": mock_responses,
        })
        result = CSRFDetectorPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert any("CSRF" in f.finding_type for f in result.findings)

    def test_ignores_form_with_token(self):
        mock_responses = {
            "/": (
                "HTTP/1.1 200 OK\r\n\r\n"
                '<html><body>'
                '<form method="POST">'
                '<input type="hidden" name="csrf_token" value="abc123">'
                '<input type="text" name="data">'
                '</form>'
                '</body></html>'
            ),
        }
        ctx = _make_ctx(config={
            "_test_paths": ["/"],
            "_mock_responses": mock_responses,
        })
        result = CSRFDetectorPlugin().run(ctx)
        form_findings = [f for f in result.findings if "CSRF-Form" in f.finding_type]
        assert len(form_findings) == 0

    def test_detects_missing_samesite(self):
        mock_responses = {
            "/": (
                "HTTP/1.1 200 OK\r\n"
                "Set-Cookie: session=abc123; HttpOnly\r\n\r\n"
                '<html><body>Page</body></html>'
            ),
        }
        ctx = _make_ctx(config={
            "_test_paths": ["/"],
            "_mock_responses": mock_responses,
        })
        result = CSRFDetectorPlugin().run(ctx)
        cookie_findings = [f for f in result.findings if "Cookie" in f.finding_type]
        assert len(cookie_findings) >= 1
        assert cookie_findings[0].confidence == "CONFIRMED"

    def test_no_csrf_issues(self):
        mock_responses = {
            "/": (
                "HTTP/1.1 200 OK\r\n"
                "Set-Cookie: session=abc; SameSite=Strict\r\n\r\n"
                '<html><body>'
                '<form method="GET"><input name="q"></form>'
                '</body></html>'
            ),
        }
        ctx = _make_ctx(config={
            "_test_paths": ["/"],
            "_mock_responses": mock_responses,
        })
        result = CSRFDetectorPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL


# =====================================================================
# 3. Directory Brute-Force Tests
# =====================================================================

class TestDirBruteforce:

    def test_plugin_contract(self):
        p = DirBruteforcePlugin()
        assert p.name() == "dir_bruteforce"
        assert p.category() == "web"
        assert "T1083" in p.mitre_ids()

    def test_discovers_sensitive_paths(self):
        mock_responses = {
            "/.env": 200,
            "/.git/config": 200,
            "/admin": 302,
            "/robots.txt": 200,
            "/login": 404,
        }
        ctx = _make_ctx(config={
            "_wordlist": list(mock_responses.keys()),
            "_mock_responses": mock_responses,
        })
        result = DirBruteforcePlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert len(result.findings) == 4  # .env, .git, admin(302), robots

    def test_env_file_is_critical(self):
        mock_responses = {"/.env": 200}
        ctx = _make_ctx(config={
            "_wordlist": ["/.env"],
            "_mock_responses": mock_responses,
        })
        result = DirBruteforcePlugin().run(ctx)
        assert result.findings[0].severity == "Critical"
        assert result.findings[0].confidence == "CONFIRMED"

    def test_403_reported_as_low(self):
        mock_responses = {"/secret": 403}
        ctx = _make_ctx(config={
            "_wordlist": ["/secret"],
            "_mock_responses": mock_responses,
        })
        result = DirBruteforcePlugin().run(ctx)
        assert result.findings[0].severity == "Low"

    def test_404_not_reported(self):
        mock_responses = {"/nothing": 404, "/also_nothing": 404}
        ctx = _make_ctx(config={
            "_wordlist": ["/nothing", "/also_nothing"],
            "_mock_responses": mock_responses,
        })
        result = DirBruteforcePlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL
        assert len(result.findings) == 0

    def test_writes_evidence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_responses = {"/admin": 200}
            ctx = PluginExecutionContext(
                target="http://example.com",
                target_host="example.com",
                base_url="http://example.com",
                scope=ScopeConfig(allowed_targets=["http://example.com"]),
                evidence_dir=tmpdir,
                config={"_wordlist": ["/admin"], "_mock_responses": mock_responses},
            )
            result = DirBruteforcePlugin().run(ctx)
            assert len(result.evidence_files) == 1
            assert os.path.exists(result.evidence_files[0])


# =====================================================================
# 4. SQLi Scanner Tests
# =====================================================================

class TestSQLiScanner:

    def test_plugin_contract(self):
        p = SQLiScannerPlugin()
        assert p.name() == "sqli_scanner"
        assert p.category() == "web"
        assert "T1190" in p.mitre_ids()

    def test_detects_mysql_error(self):
        mock_responses = {
            "id_single_quote": (
                'Warning: mysql_fetch_array(): supplied argument is not a valid '
                'MySQL result resource in /var/www/index.php on line 12'
            ),
        }
        ctx = _make_ctx(config={
            "_test_params": ["id"],
            "_mock_responses": mock_responses,
        })
        result = SQLiScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert len(result.findings) >= 1
        assert result.findings[0].severity == "Critical"
        assert result.findings[0].confidence == "CONFIRMED"
        assert "MySQL" in result.findings[0].evidence_snippet

    def test_detects_postgresql_error(self):
        mock_responses = {
            "user_single_quote": 'ERROR: PostgreSQL ERROR: syntax error at position 32',
        }
        ctx = _make_ctx(config={
            "_test_params": ["user"],
            "_mock_responses": mock_responses,
        })
        result = SQLiScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert "PostgreSQL" in result.findings[0].evidence_snippet

    def test_detects_generic_sqlstate(self):
        mock_responses = {
            "page_single_quote": 'SQLSTATE[42000]: Syntax error or access violation',
        }
        ctx = _make_ctx(config={
            "_test_params": ["page"],
            "_mock_responses": mock_responses,
        })
        result = SQLiScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS

    def test_no_sqli_found(self):
        mock_responses = {
            "id_single_quote": "<html>Normal page</html>",
            "id_or_true": "<html>Normal page</html>",
            "id_union_select": "<html>Normal page</html>",
            "id_comment": "<html>Normal page</html>",
            "id_time_based": "<html>Normal page</html>",
            "id_double_quote": "<html>Normal page</html>",
            "id_integer_overflow": "<html>Normal page</html>",
        }
        ctx = _make_ctx(config={
            "_test_params": ["id"],
            "_mock_responses": mock_responses,
        })
        result = SQLiScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL

    def test_breaks_on_first_confirmed(self):
        """Once SQLi is confirmed on a param, skip remaining payloads for that param."""
        call_count = 0
        mock_responses = {
            "id_single_quote": 'You have an error in your SQL syntax near MySQL',
            "id_or_true": "Should not be checked",
        }
        ctx = _make_ctx(config={
            "_test_params": ["id"],
            "_mock_responses": mock_responses,
        })
        result = SQLiScannerPlugin().run(ctx)
        # Only 1 finding per param since it breaks after first confirmation
        assert len(result.findings) == 1


# =====================================================================
# 5. Auto-Discovery Tests
# =====================================================================

class TestAutoDiscovery:

    def test_discover_loads_all_builtins(self):
        reg = PluginRegistry()
        count = reg.register_builtins()
        assert count == 12  # 5 web + 2 network + 2 recon + 3 auth
        assert reg.get("header_analyzer") is not None
        assert reg.get("xss_scanner") is not None
        assert reg.get("csrf_detector") is not None
        assert reg.get("dir_bruteforce") is not None
        assert reg.get("sqli_scanner") is not None

    def test_discover_all_are_web_category(self):
        reg = PluginRegistry()
        reg.register_builtins()
        web_plugins = reg.filter_by_category("web")
        assert len(web_plugins) == 5  # header, xss, csrf, dir, sqli

    def test_discover_coverage_report(self):
        reg = PluginRegistry()
        reg.register_builtins()
        universe = ["T1190", "T1059.007", "T1189", "T1083", "T1046"]
        report = reg.coverage_report(universe)
        assert report["covered"] == 5   # All covered now with Phase 3
        assert report["uncovered"] == 0
        assert report["coverage_pct"] == 100.0

    def test_discover_invalid_directory(self):
        reg = PluginRegistry()
        count = reg.discover("/nonexistent/path")
        assert count == 0

    def test_discover_idempotent(self):
        """Calling discover twice doesn't duplicate plugins."""
        reg = PluginRegistry()
        count1 = reg.register_builtins()
        count2 = reg.register_builtins()
        assert count1 == 12
        assert count2 == 0  # Already registered, not duplicated
        assert len(reg) == 12


# =====================================================================
# 6. Multi-Plugin Campaign Test
# =====================================================================

class TestMultiPluginCampaign:

    def setup_method(self):
        global_kill.clear()

    def test_full_campaign_multiple_plugins(self):
        """Run a campaign with all 5 plugins through the orchestrator."""
        reg = PluginRegistry()
        reg.register_builtins()
        audit = AuditLogger()

        mock_headers = "HTTP/1.1 200 OK\r\nServer: nginx\r\n"
        mock_xss = {"q_script_alert": '<script>alert("XSS")</script>'}
        mock_csrf = {"/login": (
            "HTTP/1.1 200 OK\r\n\r\n"
            '<form method="POST"><input name="user"></form>'
        )}
        mock_dir = {"/.env": 200, "/admin": 404}
        mock_sqli = {"id_single_quote": "<html>Normal</html>"}

        orb = Orchestrator(registry=reg, audit=audit)
        camp = Campaign(
            "full_web_scan",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="header_analyzer",
                             config={"_mock_headers": mock_headers}),
                CampaignStep(plugin_name="xss_scanner",
                             config={"_test_params": ["q"], "_mock_responses": mock_xss}),
                CampaignStep(plugin_name="csrf_detector",
                             config={"_test_paths": ["/login"], "_mock_responses": mock_csrf}),
                CampaignStep(plugin_name="dir_bruteforce",
                             config={"_wordlist": ["/.env", "/admin"],
                                     "_mock_responses": mock_dir}),
                CampaignStep(plugin_name="sqli_scanner",
                             config={"_test_params": ["id"], "_mock_responses": mock_sqli}),
            ],
        )
        orb.schedule(camp)
        success = orb.run("full_web_scan")

        assert success is True
        assert camp.status == "completed"
        assert len(camp.results) == 5

        # Should have findings from header, xss, csrf, dir plugins
        assert len(camp.findings) > 0

        # Scoring
        score = campaign_score(camp.results)
        assert score["total_steps"] == 5

        # Audit trail
        entries = audit.get_entries()
        assert len(entries) >= 6  # scheduled + 5 step_started

        # Canonical adaptation
        all_canonical = []
        for result in camp.results:
            all_canonical.extend(adapt_results_to_canonical(result))
        assert all(c["redteam_source"] is True for c in all_canonical)

    def test_campaign_mitre_coverage(self):
        """Verify MITRE coverage across all plugins in a campaign."""
        reg = PluginRegistry()
        reg.register_builtins()

        techniques = reg.covered_techniques()
        assert "T1190" in techniques      # SQLi + Header
        assert "T1059.007" in techniques  # XSS
        assert "T1189" in techniques      # CSRF
        assert "T1083" in techniques      # DirBrute
