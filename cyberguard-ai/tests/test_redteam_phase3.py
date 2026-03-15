"""
tests/test_redteam_phase3.py
Tests for Phase 3 — Network & Recon Plugins.

Tests prove:
  - Port scanner detects open ports and classifies risk
  - Subdomain discovery finds subdomains from CT/DNS
  - Tech fingerprint identifies technologies from headers/body
  - SSL analyzer detects weak protocols, ciphers, expired certs
  - Auto-discovery loads all 9 plugins
  - Full network recon campaign via orchestrator
  - MITRE coverage with all plugins registered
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
from redteam.safety import AuditLogger, global_kill
from redteam.scoring import campaign_score
from redteam.finding_adapter import adapt_results_to_canonical

from redteam.plugins.port_scanner import PortScannerPlugin
from redteam.plugins.subdomain_discovery import SubdomainDiscoveryPlugin
from redteam.plugins.tech_fingerprint import TechFingerprintPlugin
from redteam.plugins.ssl_analyzer import SSLAnalyzerPlugin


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
# 1. Port Scanner Tests
# =====================================================================

class TestPortScanner:

    def test_plugin_contract(self):
        p = PortScannerPlugin()
        assert p.name() == "port_scanner"
        assert p.category() == "network"
        assert "T1046" in p.mitre_ids()

    def test_detects_open_ports(self):
        mock_output = (
            "Starting Nmap 7.92\n"
            "PORT     STATE SERVICE VERSION\n"
            "22/tcp   open  ssh     OpenSSH 8.9p1\n"
            "80/tcp   open  http    Apache httpd 2.4.52\n"
            "443/tcp  open  https\n"
            "3306/tcp open  mysql   MySQL 8.0.28\n"
            "Nmap done: 1 IP address\n"
        )
        ctx = _make_ctx(config={"_mock_output": mock_output, "include_info": True})
        result = PortScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        ports_found = [f.url for f in result.findings]
        assert any("3306" in p for p in ports_found)  # MySQL - Critical
        assert any("22" in p for p in ports_found)     # SSH - Info

    def test_mysql_is_critical(self):
        mock_output = "3306/tcp open  mysql   MySQL 8.0.28\n"
        ctx = _make_ctx(config={"_mock_output": mock_output})
        result = PortScannerPlugin().run(ctx)
        assert result.findings[0].severity == "Critical"
        assert result.findings[0].confidence == "CONFIRMED"

    def test_redis_is_critical(self):
        mock_output = "6379/tcp open  redis   Redis 7.0.5\n"
        ctx = _make_ctx(config={"_mock_output": mock_output})
        result = PortScannerPlugin().run(ctx)
        assert result.findings[0].severity == "Critical"

    def test_telnet_is_critical(self):
        mock_output = "23/tcp   open  telnet  Linux telnetd\n"
        ctx = _make_ctx(config={"_mock_output": mock_output})
        result = PortScannerPlugin().run(ctx)
        assert result.findings[0].severity == "Critical"

    def test_no_open_ports(self):
        mock_output = "All 1000 scanned ports are closed\n"
        ctx = _make_ctx(config={"_mock_output": mock_output})
        result = PortScannerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL

    def test_writes_evidence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mock_output = "22/tcp open ssh OpenSSH 8.9\n"
            ctx = PluginExecutionContext(
                target="http://example.com",
                target_host="example.com",
                base_url="http://example.com",
                scope=ScopeConfig(allowed_targets=["http://example.com"]),
                evidence_dir=tmpdir,
                config={"_mock_output": mock_output, "include_info": True},
            )
            result = PortScannerPlugin().run(ctx)
            assert len(result.evidence_files) == 1
            assert os.path.exists(result.evidence_files[0])


# =====================================================================
# 2. Subdomain Discovery Tests
# =====================================================================

class TestSubdomainDiscovery:

    def test_plugin_contract(self):
        p = SubdomainDiscoveryPlugin()
        assert p.name() == "subdomain_discovery"
        assert p.category() == "recon"
        assert "T1596" in p.mitre_ids()

    def test_discovers_from_ct_logs(self):
        mock_ct = [
            "admin.example.com",
            "dev.example.com",
            "mail.example.com",
        ]
        ctx = _make_ctx(config={"_mock_ct_results": mock_ct})
        result = SubdomainDiscoveryPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert len(result.findings) >= 2  # admin + dev are high-risk
        assert result.metadata.get("total_discovered") == 3

    def test_discovers_from_dns(self):
        mock_dns = {
            "admin": "192.168.1.10",
            "staging": "192.168.1.20",
            "www": "192.168.1.1",
        }
        ctx = _make_ctx(config={
            "_mock_ct_results": [],
            "_mock_dns_results": mock_dns,
        })
        result = SubdomainDiscoveryPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        assert result.metadata["total_discovered"] == 3

    def test_admin_subdomain_is_high(self):
        ctx = _make_ctx(config={
            "_mock_ct_results": ["admin.example.com"],
        })
        result = SubdomainDiscoveryPlugin().run(ctx)
        admin_findings = [f for f in result.findings if "admin" in f.title]
        assert len(admin_findings) >= 1
        assert admin_findings[0].severity == "High"

    def test_redis_subdomain_is_high(self):
        ctx = _make_ctx(config={
            "_mock_ct_results": ["redis.example.com"],
        })
        result = SubdomainDiscoveryPlugin().run(ctx)
        assert result.findings[0].severity == "High"

    def test_no_subdomains_found(self):
        ctx = _make_ctx(config={
            "_mock_ct_results": [],
            "_mock_dns_results": {},
        })
        result = SubdomainDiscoveryPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL

    def test_deduplicates(self):
        mock_ct = ["admin.example.com"]
        mock_dns = {"admin": "192.168.1.10"}  # Same subdomain from both sources
        ctx = _make_ctx(config={
            "_mock_ct_results": mock_ct,
            "_mock_dns_results": mock_dns,
        })
        result = SubdomainDiscoveryPlugin().run(ctx)
        admin_findings = [f for f in result.findings if "admin" in f.title.lower()]
        assert len(admin_findings) == 1  # Not duplicated


# =====================================================================
# 3. Technology Fingerprint Tests
# =====================================================================

class TestTechFingerprint:

    def test_plugin_contract(self):
        p = TechFingerprintPlugin()
        assert p.name() == "tech_fingerprint"
        assert p.category() == "recon"
        assert "T1592" in p.mitre_ids()

    def test_detects_from_headers(self):
        mock_response = (
            "HTTP/1.1 200 OK\r\n"
            "Server: Apache/2.4.52 (Ubuntu)\r\n"
            "X-Powered-By: PHP/8.1.2\r\n"
            "Content-Type: text/html\r\n\r\n"
            "<html><body>Hello</body></html>"
        )
        ctx = _make_ctx(config={"_mock_response": mock_response})
        result = TechFingerprintPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.SUCCESS
        tech_names = [f.title for f in result.findings]
        assert any("Apache" in t for t in tech_names)
        assert any("PHP" in t for t in tech_names)

    def test_detects_wordpress_from_body(self):
        mock_response = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n\r\n"
            '<html><head><meta name="generator" content="WordPress 6.1"/></head>'
            '<body><link href="/wp-content/themes/theme.css"></body></html>'
        )
        ctx = _make_ctx(config={"_mock_response": mock_response})
        result = TechFingerprintPlugin().run(ctx)
        wp_findings = [f for f in result.findings if "WordPress" in f.title]
        assert len(wp_findings) >= 1
        assert wp_findings[0].severity == "High"  # CMS exposure is High

    def test_detects_nginx_version(self):
        mock_response = (
            "HTTP/1.1 200 OK\r\n"
            "Server: nginx/1.22.1\r\n\r\n"
            "<html><body>Page</body></html>"
        )
        ctx = _make_ctx(config={"_mock_response": mock_response})
        result = TechFingerprintPlugin().run(ctx)
        nginx_findings = [f for f in result.findings if "Nginx" in f.title]
        assert len(nginx_findings) >= 1
        assert "1.22.1" in nginx_findings[0].title

    def test_detects_react(self):
        mock_response = (
            "HTTP/1.1 200 OK\r\n\r\n"
            '<html><body><script src="/static/js/react.min.js"></script></body></html>'
        )
        ctx = _make_ctx(config={"_mock_response": mock_response, "include_info": True})
        result = TechFingerprintPlugin().run(ctx)
        react_findings = [f for f in result.findings if "React" in f.title]
        assert len(react_findings) >= 1

    def test_no_tech_detected(self):
        mock_response = (
            "HTTP/1.1 200 OK\r\n\r\n"
            "<html><body>Minimal page</body></html>"
        )
        ctx = _make_ctx(config={"_mock_response": mock_response})
        result = TechFingerprintPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL

    def test_version_detection(self):
        mock_response = (
            "HTTP/1.1 200 OK\r\n"
            "Server: Apache/2.4.52\r\n\r\n"
            "<html></html>"
        )
        ctx = _make_ctx(config={"_mock_response": mock_response})
        result = TechFingerprintPlugin().run(ctx)
        assert any("2.4.52" in f.title for f in result.findings)
        # With version → CONFIRMED confidence
        versioned = [f for f in result.findings if "2.4.52" in f.title]
        assert versioned[0].confidence == "CONFIRMED"


# =====================================================================
# 4. SSL/TLS Analyzer Tests
# =====================================================================

class TestSSLAnalyzer:

    def test_plugin_contract(self):
        p = SSLAnalyzerPlugin()
        assert p.name() == "ssl_analyzer"
        assert p.category() == "network"
        assert "T1573" in p.mitre_ids()

    def test_detects_expired_cert(self):
        mock_data = (
            "subject= CN = example.com\n"
            "notAfter=Jan 01 00:00:00 2020 GMT\n"
            "Not After : Jan 01 00:00:00 2020 GMT\n"
        )
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        expired = [f for f in result.findings if "EXPIRED" in f.title.upper() or "SSL-Expired" in f.finding_type]
        assert len(expired) >= 1
        assert expired[0].severity == "Critical"

    def test_detects_weak_protocol(self):
        mock_data = (
            "Protocol  : TLSv1.0\n"
            "Cipher    : AES256-SHA\n"
        )
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        protocol_findings = [f for f in result.findings if "WeakProtocol" in f.finding_type]
        assert len(protocol_findings) >= 1
        assert protocol_findings[0].severity == "High"

    def test_detects_sslv3(self):
        mock_data = "Protocol  : SSLv3 supported\n"
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        sslv3 = [f for f in result.findings if "SSLv3" in f.title]
        assert len(sslv3) >= 1
        assert sslv3[0].severity == "Critical"

    def test_detects_weak_cipher_rc4(self):
        mock_data = (
            "Protocol : TLSv1.2\n"
            "Cipher   : RC4-SHA\n"
        )
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        rc4 = [f for f in result.findings if "RC4" in f.title]
        assert len(rc4) >= 1
        assert rc4[0].severity == "High"

    def test_detects_null_cipher(self):
        mock_data = "Cipher : NULL-SHA256\n"
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        null_findings = [f for f in result.findings if "NULL" in f.title]
        assert len(null_findings) >= 1
        assert null_findings[0].severity == "Critical"

    def test_detects_self_signed(self):
        mock_data = (
            "subject= CN = example.com\n"
            "Verify return code: 18 (self-signed certificate)\n"
        )
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        self_signed = [f for f in result.findings if "SelfSigned" in f.finding_type]
        assert len(self_signed) >= 1

    def test_detects_cn_mismatch(self):
        mock_data = "subject= CN = wrong-host.com\n"
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        mismatch = [f for f in result.findings if "Mismatch" in f.finding_type]
        assert len(mismatch) >= 1

    def test_clean_ssl_config(self):
        mock_data = (
            "subject= CN = example.com\n"
            "Protocol  : TLSv1.3\n"
            "Cipher    : TLS_AES_256_GCM_SHA384\n"
        )
        ctx = _make_ctx(config={"_mock_ssl_data": mock_data})
        result = SSLAnalyzerPlugin().run(ctx)
        assert result.outcome == ExecutionOutcome.NO_SIGNAL


# =====================================================================
# 5. Full Auto-Discovery (All 9 Plugins)
# =====================================================================

class TestFullDiscovery:

    def test_discover_all_9_plugins(self):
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
        assert len(web) == 5      # header, xss, csrf, dir, sqli
        assert len(network) == 2  # port_scanner, ssl_analyzer
        assert len(recon) == 2    # subdomain, tech_fingerprint

    def test_full_mitre_coverage(self):
        reg = PluginRegistry()
        reg.register_builtins()
        universe = [
            "T1190",      # SQLi + Header
            "T1059.007",  # XSS
            "T1189",      # CSRF
            "T1083",      # DirBrute
            "T1046",      # PortScan
            "T1596",      # Subdomain
            "T1592",      # TechFingerprint
            "T1573",      # SSL
        ]
        report = reg.coverage_report(universe)
        assert report["covered"] == 8
        assert report["uncovered"] == 0
        assert report["coverage_pct"] == 100.0


# =====================================================================
# 6. Full Recon Campaign Test
# =====================================================================

class TestFullReconCampaign:

    def setup_method(self):
        global_kill.clear()

    def test_network_recon_campaign(self):
        """Run a full network recon campaign with all 4 Phase 3 plugins."""
        reg = PluginRegistry()
        reg.register_builtins()
        audit = AuditLogger()

        nmap_out = "22/tcp open ssh OpenSSH 8.9\n3306/tcp open mysql MySQL 8.0\n"
        ct_results = ["admin.example.com", "staging.example.com"]
        tech_response = (
            "HTTP/1.1 200 OK\r\n"
            "Server: nginx/1.22.1\r\n"
            "X-Powered-By: PHP/8.1\r\n\r\n"
            "<html><body>Hello</body></html>"
        )
        ssl_data = (
            "subject= CN = example.com\n"
            "Protocol  : TLSv1.0\n"
            "Cipher    : RC4-SHA\n"
        )

        orb = Orchestrator(registry=reg, audit=audit)
        camp = Campaign(
            "network_recon",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="port_scanner",
                             config={"_mock_output": nmap_out, "include_info": True}),
                CampaignStep(plugin_name="subdomain_discovery",
                             config={"_mock_ct_results": ct_results}),
                CampaignStep(plugin_name="tech_fingerprint",
                             config={"_mock_response": tech_response}),
                CampaignStep(plugin_name="ssl_analyzer",
                             config={"_mock_ssl_data": ssl_data}),
            ],
        )
        orb.schedule(camp)
        success = orb.run("network_recon")

        assert success is True
        assert camp.status == "completed"
        assert len(camp.results) == 4

        # Should have findings from all 4 plugins
        assert len(camp.findings) >= 6

        # Scoring
        score = campaign_score(camp.results)
        assert score["total_steps"] == 4
        assert score["total_findings"] >= 6

        # Canonical adaptation
        all_canonical = []
        for result in camp.results:
            all_canonical.extend(adapt_results_to_canonical(result))
        assert all(c["redteam_source"] is True for c in all_canonical)

    def test_combined_web_and_network_campaign(self):
        """Run all 9 plugins in a single campaign."""
        reg = PluginRegistry()
        reg.register_builtins()

        orb = Orchestrator(registry=reg)
        camp = Campaign(
            "full_recon",
            target="http://example.com",
            scope=ScopeConfig(allowed_targets=["http://example.com"]),
            steps=[
                CampaignStep(plugin_name="header_analyzer",
                             config={"_mock_headers": "HTTP/1.1 200 OK\r\nServer: nginx\r\n"}),
                CampaignStep(plugin_name="xss_scanner",
                             config={"_test_params": ["q"], "_mock_responses": {}}),
                CampaignStep(plugin_name="csrf_detector",
                             config={"_test_paths": ["/"], "_mock_responses": {}}),
                CampaignStep(plugin_name="dir_bruteforce",
                             config={"_wordlist": ["/admin"], "_mock_responses": {"/admin": 200}}),
                CampaignStep(plugin_name="sqli_scanner",
                             config={"_test_params": ["id"], "_mock_responses": {}}),
                CampaignStep(plugin_name="port_scanner",
                             config={"_mock_output": "22/tcp open ssh\n"}),
                CampaignStep(plugin_name="subdomain_discovery",
                             config={"_mock_ct_results": [], "_mock_dns_results": {}}),
                CampaignStep(plugin_name="tech_fingerprint",
                             config={"_mock_response": "HTTP/1.1 200\r\n\r\n<html></html>"}),
                CampaignStep(plugin_name="ssl_analyzer",
                             config={"_mock_ssl_data": "Protocol : TLSv1.3\nCipher : AES256-GCM\n"}),
            ],
        )
        orb.schedule(camp)
        success = orb.run("full_recon")

        assert success is True
        assert camp.status == "completed"
        assert len(camp.results) == 9  # All 9 plugins executed
