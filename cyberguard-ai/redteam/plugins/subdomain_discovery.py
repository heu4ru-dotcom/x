"""
redteam/plugins/subdomain_discovery.py
Subdomain Discovery Plugin.

Discovers subdomains via:
  1. DNS brute-force with common subdomain prefixes
  2. Certificate Transparency log parsing (crt.sh)
  3. Analysis of discovered subdomains for security risks

Uses curl via ToolAdapterBridge for CT log queries.
MITRE ATT&CK: T1596 (Search Open Technical Databases)
"""

from __future__ import annotations

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Dict, List, Set

from redteam.models import (
    AttackResult,
    ExecutionOutcome,
    PluginCapability,
    PluginExecutionContext,
    RedTeamFinding,
)
from redteam.plugin_base import RedTeamPlugin

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Common subdomain prefixes for brute-force
# ---------------------------------------------------------------------------

COMMON_SUBDOMAINS: List[str] = [
    "www", "mail", "ftp", "smtp", "pop", "imap",
    "admin", "administrator", "cpanel", "webmail",
    "api", "api-v1", "api-v2", "api-docs",
    "dev", "development", "staging", "stage", "test", "testing",
    "qa", "uat", "sandbox", "demo", "beta",
    "cdn", "static", "assets", "media", "images",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd",
    "vpn", "remote", "gateway", "proxy",
    "ns1", "ns2", "dns", "dns1", "dns2",
    "monitor", "monitoring", "grafana", "kibana", "prometheus",
    "backup", "backups", "old", "legacy", "archive",
    "shop", "store", "blog", "forum", "wiki", "docs",
    "portal", "intranet", "internal", "private",
    "sso", "auth", "login", "oauth", "identity",
    "s3", "storage", "bucket", "files", "download",
]

# Subdomains that indicate high security risk
HIGH_RISK_PREFIXES: Set[str] = {
    "admin", "administrator", "cpanel", "db", "database",
    "mysql", "postgres", "redis", "mongo", "jenkins",
    "git", "gitlab", "backup", "backups", "internal",
    "intranet", "private", "staging", "dev", "test",
    "vpn", "remote", "monitor", "grafana", "kibana",
}


class SubdomainDiscoveryPlugin(RedTeamPlugin):
    """Discovers subdomains via DNS brute-force and CT log analysis."""

    def name(self) -> str:
        return "subdomain_discovery"

    def category(self) -> str:
        return "recon"

    def mitre_ids(self) -> List[str]:
        return ["T1596"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(
            requires_network=True,
            requires_docker=False,
            safe_mode_supported=True,
            destructive=False,
            evidence_level="stdout",
            supports_scope_filtering=True,
            supports_timeout_override=True,
            default_timeout=90,
        )

    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Discover subdomains and analyze for security risks."""
        t0 = time.time()
        target_host = context.target_host
        # Extract base domain (remove www. prefix if present)
        base_domain = target_host.lstrip("www.") if target_host.startswith("www.") else target_host
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []
        discovered: List[str] = []

        # Method 1: CT Log (crt.sh) or mock
        ct_subdomains = self._query_ct_logs(context, base_domain)
        discovered.extend(ct_subdomains)

        # Method 2: DNS brute-force (mock mode for testing)
        dns_results = context.config.get("_mock_dns_results", None)
        if dns_results is not None:
            # Test mode: use provided DNS results
            for sub, ip in dns_results.items():
                fqdn = f"{sub}.{base_domain}"
                if fqdn not in discovered:
                    discovered.append(fqdn)
        elif context.tool_runner:
            # Real mode: use dig/nslookup via tool_runner
            prefixes = context.config.get("_wordlist", COMMON_SUBDOMAINS[:20])
            for prefix in prefixes:
                if context.cancel_event and context.cancel_event.is_set():
                    break
                fqdn = f"{prefix}.{base_domain}"
                command = f'nslookup {fqdn} 2>&1 | head -10'
                try:
                    result = context.tool_runner.run_tool("nslookup", command, timeout=5)
                    if result.raw_output and "NXDOMAIN" not in result.raw_output:
                        if "Address" in result.raw_output or "Name:" in result.raw_output:
                            if fqdn not in discovered:
                                discovered.append(fqdn)
                except Exception:
                    continue

        # Analyze discovered subdomains
        raw_output_lines = [f"# Subdomain Discovery: {base_domain}",
                            f"# Discovered: {len(discovered)} subdomains\n"]

        for fqdn in sorted(set(discovered)):
            raw_output_lines.append(f"  {fqdn}")
            prefix = fqdn.split(".")[0].lower()

            if prefix in HIGH_RISK_PREFIXES:
                severity = "High"
                risk_desc = self._get_risk_description(prefix)
            else:
                severity = "Info"
                risk_desc = f"Subdomain '{fqdn}' discovered. Review for sensitive exposure."

            # Only report Medium+ findings by default
            if severity == "Info" and not context.config.get("include_info", False):
                continue

            findings.append(RedTeamFinding(
                title=f"Subdomain discovered: {fqdn}",
                severity=severity,
                finding_type="Subdomain-Discovery",
                url=f"http://{fqdn}",
                evidence_snippet=risk_desc,
                mitre_ids=["T1596"],
                remediation=self._get_remediation(prefix),
                confidence="CONFIRMED",
            ))

        # Write evidence
        if context.evidence_dir and discovered:
            evidence_path = os.path.join(
                context.evidence_dir, f"subdomains_{base_domain}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(raw_output_lines))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[SubdomainDiscovery] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=base_domain,
            findings=findings,
            raw_output="\n".join(raw_output_lines[:30]),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
            metadata={"total_discovered": len(discovered)},
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _query_ct_logs(self, context: PluginExecutionContext, domain: str) -> List[str]:
        """Query Certificate Transparency logs via crt.sh."""
        mock_ct = context.config.get("_mock_ct_results", None)
        if mock_ct is not None:
            return mock_ct

        if not context.tool_runner:
            return []

        try:
            command = f'curl -s "https://crt.sh/?q=%.{domain}&output=json" --max-time 15'
            result = context.tool_runner.run_tool("curl", command, timeout=20)
            if result.raw_output:
                # Extract domain names from JSON-like output
                names = set()
                for match in re.finditer(r'"name_value"\s*:\s*"([^"]+)"', result.raw_output):
                    name = match.group(1).strip().lower()
                    if name.endswith(f".{domain}") or name == domain:
                        # Remove wildcard prefix
                        name = name.lstrip("*.")
                        names.add(name)
                return sorted(names)
        except Exception as e:
            logger.warning(f"[SubdomainDiscovery] CT log query failed: {e}")

        return []

    @staticmethod
    def _get_risk_description(prefix: str) -> str:
        """Risk description based on subdomain prefix."""
        risk_map = {
            "admin": "Admin panel may be publicly accessible. High-value target.",
            "administrator": "Administrator interface exposed. Priority target for attackers.",
            "cpanel": "cPanel hosting control panel exposed. Full server compromise risk.",
            "db": "Database-related subdomain exposed. Potential data access point.",
            "database": "Database service may be exposed. Critical security risk.",
            "mysql": "MySQL service endpoint exposed. Database compromise risk.",
            "postgres": "PostgreSQL endpoint exposed. Database compromise risk.",
            "redis": "Redis service exposed. Often runs without authentication.",
            "mongo": "MongoDB endpoint exposed. Often misconfigured without auth.",
            "jenkins": "Jenkins CI/CD exposed. Often contains secrets and credentials.",
            "git": "Git service exposed. May leak source code and secrets.",
            "gitlab": "GitLab instance exposed. May contain sensitive repositories.",
            "backup": "Backup service exposed. May contain historical sensitive data.",
            "backups": "Backup storage exposed. Data exfiltration risk.",
            "internal": "Internal service exposed to public. Should be restricted.",
            "intranet": "Intranet portal publicly accessible. Access control failure.",
            "private": "Private service exposed publicly. Configuration error.",
            "staging": "Staging environment exposed. Often has weaker security.",
            "dev": "Development environment exposed. May have debug features enabled.",
            "test": "Test environment exposed. Often has default credentials.",
            "vpn": "VPN endpoint discovered. Entry point for network access.",
            "remote": "Remote access service exposed. Verify authentication strength.",
            "monitor": "Monitoring dashboard exposed. May leak infrastructure details.",
            "grafana": "Grafana dashboard exposed. May reveal metrics and infrastructure.",
            "kibana": "Kibana dashboard exposed. May reveal log data and sensitive info.",
        }
        return risk_map.get(prefix, f"Sensitive subdomain '{prefix}' discovered.")

    @staticmethod
    def _get_remediation(prefix: str) -> str:
        """Remediation advice based on subdomain type."""
        if prefix in ("admin", "administrator", "cpanel"):
            return "Restrict admin panels to internal networks or VPN. Implement strong MFA."
        if prefix in ("db", "database", "mysql", "postgres", "redis", "mongo"):
            return "Never expose database services publicly. Use VPN or SSH tunnels."
        if prefix in ("staging", "dev", "test", "qa", "uat"):
            return "Restrict non-production environments. Apply same security as production."
        if prefix in ("internal", "intranet", "private"):
            return "Internal services must not be publicly accessible. Apply firewall rules."
        if prefix in ("jenkins", "git", "gitlab"):
            return "Restrict CI/CD and source control access. Audit for credential exposure."
        return "Review subdomain exposure. Apply appropriate access restrictions."
