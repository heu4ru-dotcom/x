import pytest
from core.knowledge_mapper import KnowledgeMapper

def test_extract_apache_trusted():
    mapper = KnowledgeMapper()
    quote = "Server: Apache/2.4.49 (Unix)"
    res = mapper.extract_versioned_product(quote)
    assert res == ("Apache HTTP Server", "2.4.49")

def test_extract_apache_untrusted_long():
    mapper = KnowledgeMapper()
    # No "Server:" prefix but pattern is clear
    quote = "Apache/2.4.49"
    res = mapper.extract_versioned_product(quote)
    assert res == ("Apache HTTP Server", "2.4.49")

def test_extract_openssh_trusted():
    mapper = KnowledgeMapper()
    quote = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
    res = mapper.extract_versioned_product(quote)
    assert res == ("OpenSSH", "8.2p1")

def test_extract_openssh_alternative_format():
    mapper = KnowledgeMapper()
    quote = "SSH-2.0-OpenSSH/8.2p1"
    res = mapper.extract_versioned_product(quote)
    assert res == ("OpenSSH", "8.2p1")

def test_exact_match_lookup():
    mapper = KnowledgeMapper()
    finding = {
        "verbatim_quote": "Server: Apache/2.4.49",
        "title": "Outdated Apache"
    }
    enriched = mapper.enrich_finding(finding)
    assert enriched["product"] == "Apache HTTP Server"
    assert enriched["version"] == "2.4.49"
    assert "CVE-2021-41773" in enriched["cve_refs"]
    assert "Update to Apache HTTP Server 2.4.51" in enriched["remediation"]

def test_exact_match_failed_version():
    mapper = KnowledgeMapper()
    # 2.4.41 is in Apache pattern but NOT in KB seed data
    finding = {
        "verbatim_quote": "Server: Apache/2.4.41",
        "title": "Apache Server"
    }
    enriched = mapper.enrich_finding(finding)
    assert enriched["product"] == "Apache HTTP Server"
    assert enriched["version"] == "2.4.41"
    assert enriched["cve_refs"] == [] # Fail-closed: no CVEs for mismatched version
    assert "General hardening for Apache HTTP Server" in enriched["remediation"]

def test_no_product_found():
    mapper = KnowledgeMapper()
    finding = {
        "verbatim_quote": "HTTP/1.1 200 OK\nContent-Type: text/html",
        "title": "Generic Result"
    }
    enriched = mapper.enrich_finding(finding)
    assert "remediation" in enriched
    assert "standard hardening best practices" in enriched["remediation"]
    assert "product" not in enriched
