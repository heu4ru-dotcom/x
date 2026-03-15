"""
KnowledgeBaseEngine — Vulnerability intelligence and service mapping.

Provides a structured repository of known vulnerabilities (CVEs), 
weakness categories (CWEs), and service-specific security advisories.

Maps Service + Version → List of potential CVEs.
"""

import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

class KnowledgeBaseEngine:
    """
    Intelligence repository for vulnerability mapping.
    """

    def __init__(self):
        # In a production system, this would load from a JSON/SQLite DB or API.
        # Here we implement a structured mock for architectural demonstration.
        self._vuln_db = {
            "services": {
                "nginx": {
                    "1.19.0": ["CVE-2021-23017"],
                    "1.18.0": ["CVE-2021-23017", "CVE-2020-11724"],
                },
                "apache": {
                    "2.4.46": ["CVE-2021-26691", "CVE-2021-26690"],
                }
            },
            "cve_details": {
                "CVE-2021-23017": {
                    "title": "Nginx DNS Resolver Off-by-one",
                    "severity": "High",
                    "cvss": 8.1,
                    "cwe": "CWE-193"
                },
                "CVE-2021-26691": {
                    "title": "Apache mod_proxy Heap Overflow",
                    "severity": "Critical",
                    "cvss": 9.8,
                    "cwe": "CWE-122"
                }
            },
            "cwes": {
                "CWE-193": "Off-by-one Error",
                "CWE-122": "Heap-based Buffer Overflow",
                "CWE-79": "Cross-site Scripting (XSS)",
                "CWE-89": "SQL Injection",
            }
        }

    def get_vulnerabilities(self, service_name: str, version: str) -> List[Dict[str, Any]]:
        """Find known CVEs for a given service and version."""
        service_data = self._vuln_db["services"].get(service_name.lower(), {})
        cve_ids = service_data.get(version, [])
        
        results = []
        for cve_id in cve_ids:
            details = self._vuln_db["cve_details"].get(cve_id, {})
            results.append({
                "id": cve_id,
                **details
            })
        return results

    def get_cwe_title(self, cwe_id: str) -> str:
        """Get the human-readable title for a CWE ID."""
        return self._vuln_db["cwes"].get(cwe_id, "Unknown Weakness")

    def lookup_by_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get details for a specific CVE."""
        return self._vuln_db["cve_details"].get(cve_id)
