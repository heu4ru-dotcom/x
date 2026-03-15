"""
tests/test_redteam_phase4.py
Tests for Phase 4 — Credential Plugins + Red Team Reporting.

Tests prove:
  - Credential checker detects weak passwords, username enumeration, missing rate limiting
  - Default credentials scanner finds known service defaults
  - API key scanner detects exposed secrets in responses
  - Auto-discovery loads all 12 plugins
  - Report adapter converts Campaign → SecurityReportContractV2
  - Full auth campaign via orchestrator
"""

import os
import sys
import tempfile
import re
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from redteam.models import (
    AttackResult,
    CampaignStep,
    ExecutionOutcome,
    PluginExecutionContext,
    RedTeamFinding,
    ScopeConfig,
)
from redteam.plugin_registry import PluginRegistry
from redteam.orchestrator import Campaign, Orchestrator
from redteam.safety import AuditLogger, global_kill
from redteam.scoring import campaign_score, severity_distribution
from redteam.finding_adapter import adapt_results_to_canonical
from redteam.redteam_report import build_report_contract, _calculate_risk, _generate_executive_summary

from redteam.plugins.credential_checker import CredentialCheckerPlugin
from redteam.plugins.default_creds import DefaultCredsPlugin
from redteam.plugins.api_key_scanner import APIKeyScannerPlugin


# =====================================================================
# Helper
# =====================================================================

def _make_ctx(target_host="example.com", config=None):
    return PluginExecutionContext(
        target=f"http://{target_host}",
        target_host=target_host,
        base_url=f"http://{target_host}",
        scope=ScopeConfig(allowed_targets=[f"http://{target_host}"]),
        evidence_dir="",
        config=config or {},
    )


# =====================================================================
# 1. Credential Checker Tests
# =====================================================================

class TestCredentialChecker:

    def test_plugin_contract(self):
        p = CredentialCheckerPlugin()
        assert p.name() == "credential_checker"
        assert p.category() == "auth"
        assert "T1110" in p.mitre_ids()

    def test_detects_weak_credentials(self):
        mock_responses = {
            "/login_admin_admin": {"status": 302, "body": "Redirecting to /dashboard"},
        }
        ctx = _make_ctx(config={
            "_login_paths": ["/login"],
            "_usernames": ["admin"],
            "_passwords": ["admin"],
            "_mock_responses": mock_responses,
        })
        result = CredentialCheckerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        weak = [f for f in result.findings if "Weak" in f.finding_type]
        assert len(weak) >= 1
        assert weak[0].severity == "Critical"

    def test_detects_username_enumeration(self):
        mock_responses = {
            "/login_admin_wrong1": {"status": 401, "body": "Invalid password for admin"},
            "/login_admin_wrong2": {"status": 401, "body": "Invalid password for admin"},
            "/login_fakeuser_wrong1": {"status": 401, "body": "User not found"},
            "/login_fakeuser_wrong2": {"status": 401, "body": "User not found"},
        }
        ctx = _make_ctx(config={
            "_login_paths": ["/login"],
            "_usernames": ["admin", "fakeuser"],
            "_passwords": ["wrong1", "wrong2"],
            "_mock_responses": mock_responses,
        })
        result = CredentialCheckerPlugin().run(ctx)
        enum_findings = [f for f in result.findings if "Enumeration" in f.finding_type]
        assert len(enum_findings) >= 1

    def test_detects_missing_rate_limit(self):
        # All responses are 401 (no 429), more than 5 attempts
        mock = {}
        for user in ["admin", "test"]:
            for pwd in ["a", "b", "c", "d"]:
                mock[f"/login_{user}_{pwd}"] = {"status": 401, "body": "Invalid credentials"}
        ctx = _make_ctx(config={
            "_login_paths": ["/login"],
            "_usernames": ["admin", "test"],
            "_passwords": ["a", "b", "c", "d"],
            "_mock_responses": mock,
        })
        result = CredentialCheckerPlugin().run(ctx)
        rate_findings = [f for f in result.findings if "RateLimit" in f.finding_type]
        assert len(rate_findings) >= 1

    def test_no_weak_creds(self):
        mock = {"/login_admin_admin": {"status": 401, "body": "Invalid credentials"}}
        ctx = _make_ctx(config={
            "_login_paths": ["/login"],
            "_usernames": ["admin"],
            "_passwords": ["admin"],
            "_mock_responses": mock,
        })
        result = CredentialCheckerPlugin().run(ctx)
        weak = [f for f in result.findings if "Weak" in f.finding_type]
        assert len(weak) == 0


# =====================================================================
# 2. Default Credentials Tests
# =====================================================================

class TestDefaultCreds:

    def test_plugin_contract(self):
        p = DefaultCredsPlugin()
        assert p.name() == "default_creds"
        assert p.category() == "auth"
        assert "T1078" in p.mitre_ids()

    def test_detects_tomcat_default(self):
        mock = {"Tomcat Manager_tomcat_tomcat": {"status": 200}}
        ctx = _make_ctx(config={
            "_cred_list": [
                {"service": "Tomcat Manager", "path": "/manager/html",
                 "username": "tomcat", "password": "tomcat", "severity": "Critical"},
            ],
            "_mock_responses": mock,
        })
        result = DefaultCredsPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert result.findings[0].severity == "Critical"
        assert "tomcat" in result.findings[0].title.lower()

    def test_detects_jenkins_default(self):
        mock = {"Jenkins_admin_admin": {"status": 302}}
        ctx = _make_ctx(config={
            "_cred_list": [
                {"service": "Jenkins", "path": "/login",
                 "username": "admin", "password": "admin", "severity": "Critical"},
            ],
            "_mock_responses": mock,
        })
        result = DefaultCredsPlugin().run(ctx)
        assert len(result.findings) >= 1

    def test_no_default_creds(self):
        mock = {"Tomcat Manager_tomcat_tomcat": {"status": 401}}
        ctx = _make_ctx(config={
            "_cred_list": [
                {"service": "Tomcat Manager", "path": "/manager/html",
                 "username": "tomcat", "password": "tomcat", "severity": "Critical"},
            ],
            "_mock_responses": mock,
        })
        result = DefaultCredsPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL

    def test_writes_evidence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock = {"Grafana_admin_admin": {"status": 200}}
            ctx = PluginExecutionContext(
                target="http://example.com",
                target_host="example.com",
                base_url="http://example.com",
                scope=ScopeConfig(allowed_targets=["http://example.com"]),
                evidence_dir=tmpdir,
                config={
                    "_cred_list": [{"service": "Grafana", "path": "/login",
                                    "username": "admin", "password": "admin", "severity": "High"}],
                    "_mock_responses": mock,
                },
            )
            result = DefaultCredsPlugin().run(ctx)
            assert len(result.evidence_files) == 1
            assert os.path.exists(result.evidence_files[0])


# =====================================================================
# 3. API Key Scanner Tests
# =====================================================================

class TestAPIKeyScanner:

    def test_plugin_contract(self):
        p = APIKeyScannerPlugin()
        assert p.name() == "api_key_scanner"
        assert p.category() == "auth"
        assert "T1552" in p.mitre_ids()

    def test_detects_aws_key(self):
        mock = {"/.env": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
        ctx = _make_ctx(config={"_scan_paths": ["/.env"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        aws_findings = [f for f in result.findings if "AWS" in f.title]
        assert len(aws_findings) >= 1
        assert aws_findings[0].severity == "Critical"

    def test_detects_private_key(self):
        mock = {"/config.json": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK..."}
        ctx = _make_ctx(config={"_scan_paths": ["/config.json"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        pk = [f for f in result.findings if "Private Key" in f.title]
        assert len(pk) >= 1
        assert pk[0].severity == "Critical"

    def test_detects_jwt_token(self):
        mock = {"/api/config": "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}
        ctx = _make_ctx(config={"_scan_paths": ["/api/config"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        jwt_findings = [f for f in result.findings if "JWT" in f.title]
        assert len(jwt_findings) >= 1

    def test_detects_github_token(self):
        mock = {"/.env": "GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"}
        ctx = _make_ctx(config={"_scan_paths": ["/.env"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        gh_findings = [f for f in result.findings if "GitHub" in f.title]
        assert len(gh_findings) >= 1

    def test_detects_database_url(self):
        mock = {"/.env": "DATABASE_URL=postgres://dbuser:s3cretP@ss@db.example.com:5432/mydb"}
        ctx = _make_ctx(config={"_scan_paths": ["/.env"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        db_findings = [f for f in result.findings if "Database" in f.title]
        assert len(db_findings) >= 1

    def test_no_secrets_found(self):
        mock = {"/.env": "# This is a comment\nDEBUG=true\nNODE_ENV=production"}
        ctx = _make_ctx(config={"_scan_paths": ["/.env"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL

    def test_deduplicates(self):
        mock = {"/.env": "AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLE"}  # Same key twice
        ctx = _make_ctx(config={"_scan_paths": ["/.env"], "_mock_responses": mock})
        result = APIKeyScannerPlugin().run(ctx)
        aws_findings = [f for f in result.findings if "AWS" in f.title]
        assert len(aws_findings) == 1  # Deduplicated


# =====================================================================
# 4. Full Auto-Discovery (All 12 Plugins)
# =====================================================================

class TestFullDiscoveryPhase4:

    def test_discover_all_12_plugins(self):
        reg = PluginRegistry()
        count = reg.register_builtins()
        assert count == 12
        assert len(reg) == 12

    def test_all_categories(self):
        reg = PluginRegistry()
        reg.register_builtins()
        web = reg.filter_by_category("web")
        network = reg.filter_by_category("network")
        recon = reg.filter_by_category("recon")
        auth = reg.filter_by_category("auth")
        assert len(web) == 5
        assert len(network) == 2
        assert len(recon) == 2
        assert len(auth) == 3

    def test_full_mitre_coverage(self):
        reg = PluginRegistry()
        reg.register_builtins()
        universe = [
            "T1190", "T1059.007", "T1189", "T1083",  # Web
            "T1046", "T1573",                          # Network
            "T1596", "T1592",                          # Recon
            "T1110", "T1078", "T1552",                 # Auth
        ]
        report = reg.coverage_report(universe)
        assert report["covered"] == 11
        assert report["uncovered"] == 0
        assert report["coverage_pct"] == 100.0


# =====================================================================
# 5. Red Team Report Adapter Tests
# =====================================================================

class TestRedTeamReport:

    def setup_method(self):
        global_kill.clear()

    def test_build_report_contract_structure(self):
        reg = PluginRegistry()
        reg.register_builtins()
        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "report_test",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="header_analyzer",
                             config={"_mock_headers": "HTTP/1.1 200 OK\r\nServer: nginx\r\n"}),
            ],
        )
        orb.schedule(camp)
        orb.run("report_test")

        contract = build_report_contract(camp)

        # Verify structure
        assert contract["contract_version"] == "cg.contract.scan.v2"
        assert contract["metadata"]["target"] == "http://example.com"
        assert contract["metadata"]["scan_id"] == "rt-report_test"
        assert contract["metadata"]["status"] == "completed"
        assert isinstance(contract["findings"], list)
        assert isinstance(contract["tool_chain"], list)
        assert len(contract["tool_chain"]) == 1
        assert "RedTeam: header_analyzer" in contract["tool_chain"][0]["tool"]
        assert contract["integrity_hash"]

    def test_findings_converted_correctly(self):
        reg = PluginRegistry()
        reg.register_builtins()
        orb = Orchestrator(registry=reg)

        mock_responses = {
            "Tomcat Manager_tomcat_tomcat": {"status": 200},
        }
        camp = Campaign(
            "cred_report",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="default_creds", config={
                    "_cred_list": [{"service": "Tomcat Manager", "path": "/manager/html",
                                    "username": "tomcat", "password": "tomcat", "severity": "Critical"}],
                    "_mock_responses": mock_responses,
                }),
            ],
        )
        orb.schedule(camp)
        orb.run("cred_report")

        contract = build_report_contract(camp)
        assert len(contract["findings"]) >= 1
        finding = contract["findings"][0]
        assert finding["id"].startswith("RT-")
        assert finding["severity"] in ("Critical", "High", "Medium", "Low", "Info")
        assert finding["confidence_label"] in ("CONFIRMED", "LIKELY", "LEAD")
        assert finding["tool"].startswith("redteam/")
        assert finding["recommendation"]

    def test_executive_summary_auto_generated(self):
        reg = PluginRegistry()
        reg.register_builtins()
        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "summary_test",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="dir_bruteforce",
                             config={"_wordlist": ["/.env"], "_mock_responses": {"/.env": 200}}),
            ],
        )
        orb.schedule(camp)
        orb.run("summary_test")

        contract = build_report_contract(camp)
        summary = contract["metadata"]["executive_summary"]
        assert "summary_test" in summary
        assert "example.com" in summary
        assert len(summary) > 50

    def test_risk_calculation(self):
        critical = RedTeamFinding(title="t", severity="Critical", finding_type="x", confidence="CONFIRMED")
        high = RedTeamFinding(title="t", severity="High", finding_type="x", confidence="LIKELY")

        level, score = _calculate_risk([critical])
        assert level == "Critical"
        assert score == 100.0

        level, score = _calculate_risk([high])
        assert level == "High"

        level, score = _calculate_risk([])
        assert level == "Info"
        assert score == 0.0

    def test_custom_executive_summary(self):
        reg = PluginRegistry()
        reg.register_builtins()
        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "custom_test",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[],
        )
        contract = build_report_contract(camp, executive_summary="Custom summary here.")
        assert contract["metadata"]["executive_summary"] == "Custom summary here."


# =====================================================================
# 6. Full Auth Campaign Test
# =====================================================================

class TestFullAuthCampaign:

    def setup_method(self):
        global_kill.clear()

    def test_auth_campaign_all_3_plugins(self):
        reg = PluginRegistry()
        reg.register_builtins()
        audit = AuditLogger()

        orb = Orchestrator(registry=reg, audit=audit)
        camp = Campaign(
            "auth_campaign",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="credential_checker", config={
                    "_login_paths": ["/login"],
                    "_usernames": ["admin"],
                    "_passwords": ["admin"],
                    "_mock_responses": {"/login_admin_admin": {"status": 302, "body": "OK"}},
                }),
                CampaignStep(plugin_name="default_creds", config={
                    "_cred_list": [{"service": "Jenkins", "path": "/login",
                                    "username": "admin", "password": "admin", "severity": "Critical"}],
                    "_mock_responses": {"Jenkins_admin_admin": {"status": 200}},
                }),
                CampaignStep(plugin_name="api_key_scanner", config={
                    "_scan_paths": ["/.env"],
                    "_mock_responses": {"/.env": "AKIAIOSFODNN7EXAMPLE"},
                }),
            ],
        )
        orb.schedule(camp)
        success = orb.run("auth_campaign")

        assert success is True
        assert camp.status == "completed"
        assert len(camp.results) == 3
        assert len(camp.findings) >= 3  # At least one from each plugin

        # Build report
        contract = build_report_contract(camp)
        assert contract["metadata"]["risk_level"] == "Critical"
        assert len(contract["findings"]) >= 3
        assert len(contract["tool_chain"]) == 3
