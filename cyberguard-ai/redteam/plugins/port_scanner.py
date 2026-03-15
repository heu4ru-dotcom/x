"""
redteam/plugins/port_scanner.py
Port Scanner Plugin — wraps Nmap via ToolAdapterBridge.

Discovers open ports, identifies services, and reports potential
security risks from exposed services.

MITRE ATT&CK: T1046 (Network Service Discovery)
"""

from __future__ import annotations

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Dict, List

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
# High-risk services and their security implications
# ---------------------------------------------------------------------------

HIGH_RISK_SERVICES: Dict[int, Dict[str, str]] = {
    21:   {"service": "FTP", "severity": "High",
           "risk": "FTP transmits credentials in cleartext. May allow anonymous access."},
    22:   {"service": "SSH", "severity": "Info",
           "risk": "SSH is generally secure. Verify key-based auth and disable root login."},
    23:   {"service": "Telnet", "severity": "Critical",
           "risk": "Telnet transmits all data in cleartext. Must be disabled immediately."},
    25:   {"service": "SMTP", "severity": "Medium",
           "risk": "Open SMTP relay can be used for spam. Verify relay restrictions."},
    53:   {"service": "DNS", "severity": "Low",
           "risk": "Open DNS may allow zone transfers or cache poisoning."},
    80:   {"service": "HTTP", "severity": "Info",
           "risk": "HTTP is unencrypted. Verify HTTPS redirect is enforced."},
    110:  {"service": "POP3", "severity": "High",
           "risk": "POP3 transmits credentials in cleartext."},
    135:  {"service": "MSRPC", "severity": "High",
           "risk": "MS-RPC can expose Windows services to attack."},
    139:  {"service": "NetBIOS", "severity": "High",
           "risk": "NetBIOS can leak host information and enable SMB attacks."},
    143:  {"service": "IMAP", "severity": "Medium",
           "risk": "IMAP transmits credentials in cleartext unless using STARTTLS."},
    443:  {"service": "HTTPS", "severity": "Info",
           "risk": "HTTPS endpoint detected. Verify certificate and cipher configuration."},
    445:  {"service": "SMB", "severity": "High",
           "risk": "SMB can be exploited for lateral movement and ransomware deployment."},
    1433: {"service": "MSSQL", "severity": "Critical",
           "risk": "Database port exposed to network. High risk of data exfiltration."},
    1521: {"service": "Oracle DB", "severity": "Critical",
           "risk": "Database port exposed to network. Restrict access immediately."},
    3306: {"service": "MySQL", "severity": "Critical",
           "risk": "Database port exposed to network. High risk of data exfiltration."},
    3389: {"service": "RDP", "severity": "High",
           "risk": "RDP is frequently targeted by brute-force attacks and exploits."},
    5432: {"service": "PostgreSQL", "severity": "Critical",
           "risk": "Database port exposed to network. Restrict access immediately."},
    5900: {"service": "VNC", "severity": "High",
           "risk": "VNC may transmit data unencrypted. Often has weak authentication."},
    6379: {"service": "Redis", "severity": "Critical",
           "risk": "Redis often runs without authentication. Full server compromise risk."},
    8080: {"service": "HTTP-Alt", "severity": "Low",
           "risk": "Alternative HTTP port. May expose admin panels or dev servers."},
    8443: {"service": "HTTPS-Alt", "severity": "Low",
           "risk": "Alternative HTTPS port. Verify certificate configuration."},
    27017: {"service": "MongoDB", "severity": "Critical",
            "risk": "MongoDB often runs without authentication. Full data exposure risk."},
}


class PortScannerPlugin(RedTeamPlugin):
    """Port scanning and service discovery via Nmap."""

    def name(self) -> str:
        return "port_scanner"

    def category(self) -> str:
        return "network"

    def mitre_ids(self) -> List[str]:
        return ["T1046"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(
            requires_network=True,
            requires_docker=False,
            safe_mode_supported=True,
            destructive=False,
            evidence_level="stdout",
            supports_scope_filtering=True,
            supports_timeout_override=True,
            default_timeout=120,
        )

    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Scan target for open ports and identify risky services."""
        t0 = time.time()
        target_host = context.target_host
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []

        # Get scan output — real nmap or mock
        if context.tool_runner:
            ports_arg = context.config.get("ports", "1-1024,3306,3389,5432,5900,6379,8080,8443,27017")
            command = f"nmap -sV --top-ports 100 --host-timeout {context.timeout}s {target_host}"
            result = context.tool_runner.run_tool("nmap", command, timeout=context.timeout)
            raw_output = result.raw_output
        else:
            raw_output = context.config.get("_mock_output", "")

        if not raw_output:
            return AttackResult(
                outcome=ExecutionOutcome.TOOL_FAILURE,
                plugin_name=self.name(),
                target=target_host,
                error_message="No scan output available",
                duration_sec=round(time.time() - t0, 3),
            )

        # Parse nmap output
        open_ports = self._parse_nmap_output(raw_output)

        for port_info in open_ports:
            port = port_info["port"]
            service = port_info.get("service", "unknown")
            version = port_info.get("version", "")

            risk_info = HIGH_RISK_SERVICES.get(port)
            if risk_info:
                severity = risk_info["severity"]
                risk_desc = risk_info["risk"]
            else:
                severity = "Info"
                risk_desc = f"Open port {port} running {service}."

            # Skip Info-level unless configured to include them
            if severity == "Info" and not context.config.get("include_info", False):
                continue

            findings.append(RedTeamFinding(
                title=f"Open port {port}/{service}" + (f" ({version})" if version else ""),
                severity=severity,
                finding_type="Open-Port",
                url=f"{target_host}:{port}",
                evidence_snippet=f"Port {port} open — {service} {version}. {risk_desc}",
                mitre_ids=["T1046"],
                remediation=self._get_remediation(port, service),
                confidence="CONFIRMED",
            ))

        # Write evidence
        if context.evidence_dir and raw_output:
            evidence_path = os.path.join(
                context.evidence_dir, f"port_scan_{target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# Port Scan: {target_host}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n\n")
                    f.write(raw_output)
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[PortScanner] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_host,
            findings=findings,
            raw_output=raw_output[:2000],
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_nmap_output(raw: str) -> List[Dict[str, object]]:
        """Parse nmap -sV output into list of port info dicts."""
        ports = []
        # Match lines like: 80/tcp   open  http    Apache httpd 2.4.41
        pattern = re.compile(
            r'(\d+)/(\w+)\s+open\s+(\S+)\s*(.*)',
            re.IGNORECASE,
        )
        for line in raw.split("\n"):
            m = pattern.search(line.strip())
            if m:
                ports.append({
                    "port": int(m.group(1)),
                    "protocol": m.group(2),
                    "service": m.group(3),
                    "version": m.group(4).strip(),
                })
        return ports

    @staticmethod
    def _get_remediation(port: int, service: str) -> str:
        """Context-sensitive remediation."""
        db_ports = {3306, 5432, 1433, 1521, 27017, 6379}
        if port in db_ports:
            return (
                f"Restrict {service} (port {port}) access to authorized IPs only. "
                f"Never expose databases directly to the internet. Use VPN or SSH tunnels."
            )
        if port == 23:
            return "Disable Telnet immediately. Replace with SSH."
        if port == 3389:
            return "Restrict RDP access via VPN. Enable NLA. Use strong passwords."
        if port in (139, 445):
            return "Block SMB/NetBIOS at the firewall. Only allow internal access if needed."
        return f"Review whether port {port} ({service}) needs to be exposed. Apply firewall rules."
