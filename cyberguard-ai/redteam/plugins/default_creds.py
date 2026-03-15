"""
redteam/plugins/default_creds.py
Default Credentials Scanner Plugin.

Checks common services for factory-default credentials:
  - Web admin panels (Tomcat, Jenkins, phpMyAdmin, etc.)
  - Network devices (routers, switches)
  - Databases (MySQL root, PostgreSQL postgres, Redis no-auth)

MITRE ATT&CK: T1078 (Valid Accounts)
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import Dict, List, Tuple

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
# Default credential database: (service, path, username, password, method)
# ---------------------------------------------------------------------------

DEFAULT_CREDENTIALS: List[Dict[str, str]] = [
    # Web Admin Panels
    {"service": "Tomcat Manager", "path": "/manager/html",
     "username": "tomcat", "password": "tomcat", "severity": "Critical"},
    {"service": "Tomcat Manager", "path": "/manager/html",
     "username": "admin", "password": "admin", "severity": "Critical"},
    {"service": "Jenkins", "path": "/login",
     "username": "admin", "password": "admin", "severity": "Critical"},
    {"service": "phpMyAdmin", "path": "/phpmyadmin",
     "username": "root", "password": "", "severity": "Critical"},
    {"service": "phpMyAdmin", "path": "/phpmyadmin",
     "username": "root", "password": "root", "severity": "Critical"},
    {"service": "WordPress", "path": "/wp-login.php",
     "username": "admin", "password": "admin", "severity": "Critical"},
    {"service": "Grafana", "path": "/login",
     "username": "admin", "password": "admin", "severity": "High"},
    {"service": "Kibana", "path": "/login",
     "username": "elastic", "password": "changeme", "severity": "High"},
    {"service": "RabbitMQ", "path": "/api/whoami",
     "username": "guest", "password": "guest", "severity": "High"},
    {"service": "Elasticsearch", "path": "/_security/_authenticate",
     "username": "elastic", "password": "changeme", "severity": "Critical"},
    # Network Devices
    {"service": "Router/Switch", "path": "/login",
     "username": "admin", "password": "admin", "severity": "Critical"},
    {"service": "Router/Switch", "path": "/login",
     "username": "admin", "password": "password", "severity": "Critical"},
    {"service": "Router/Switch", "path": "/login",
     "username": "admin", "password": "1234", "severity": "Critical"},
    # Monitoring
    {"service": "Nagios", "path": "/nagios",
     "username": "nagiosadmin", "password": "nagios", "severity": "High"},
    {"service": "Zabbix", "path": "/index.php",
     "username": "Admin", "password": "zabbix", "severity": "High"},
]


class DefaultCredsPlugin(RedTeamPlugin):
    """Checks for factory-default credentials on known services."""

    def name(self) -> str:
        return "default_creds"

    def category(self) -> str:
        return "auth"

    def mitre_ids(self) -> List[str]:
        return ["T1078"]

    def capabilities(self) -> PluginCapability:
        return PluginCapability(
            requires_network=True,
            requires_docker=False,
            safe_mode_supported=True,
            destructive=False,
            evidence_level="stdout",
            supports_scope_filtering=True,
            supports_timeout_override=True,
            default_timeout=60,
        )

    def run(self, context: PluginExecutionContext) -> AttackResult:
        """Test default credentials against known service endpoints."""
        t0 = time.time()
        target_url = context.base_url or f"http://{context.target_host}"
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []
        raw_lines: List[str] = []

        cred_list = context.config.get("_cred_list", DEFAULT_CREDENTIALS)
        mock_responses = context.config.get("_mock_responses", None)

        tested_services = set()

        for cred in cred_list:
            if context.cancel_event and context.cancel_event.is_set():
                break

            service = cred["service"]
            path = cred["path"]
            username = cred["username"]
            password = cred["password"]
            full_url = f"{target_url.rstrip('/')}{path}"

            # Execute login attempt
            if mock_responses is not None:
                key = f"{service}_{username}_{password}"
                result_data = mock_responses.get(key, {"status": 401})
            elif context.tool_runner:
                auth_arg = f"-u {username}:{password}" if password else f"-u {username}:"
                command = (
                    f'curl -s -o /dev/null -w "%{{http_code}}" '
                    f'{auth_arg} --max-time 5 "{full_url}"'
                )
                result = context.tool_runner.run_tool("curl", command, timeout=10)
                try:
                    status = int(result.raw_output.strip())
                except (ValueError, IndexError):
                    status = 0
                result_data = {"status": status}
            else:
                continue

            status_code = result_data.get("status", 0)
            display_pass = password if password else "(empty)"
            raw_lines.append(f"[{service}] {full_url} {username}:{display_pass} => HTTP {status_code}")

            tested_services.add(service)

            # Check for successful authentication
            if status_code in (200, 301, 302, 303):
                findings.append(RedTeamFinding(
                    title=f"Default credentials: {service} ({username}:{display_pass})",
                    severity=cred.get("severity", "Critical"),
                    finding_type="Default-Credentials",
                    url=full_url,
                    parameter=f"username={username}",
                    evidence_snippet=(
                        f"{service} accepted default credentials "
                        f"{username}:{display_pass} (HTTP {status_code}). "
                        f"Full administrative access likely available."
                    ),
                    mitre_ids=["T1078"],
                    remediation=(
                        f"Change default credentials for {service} immediately. "
                        f"Implement strong password policies. Disable default accounts."
                    ),
                    confidence="CONFIRMED",
                ))

        # Write evidence
        if context.evidence_dir and raw_lines:
            evidence_path = os.path.join(
                context.evidence_dir, f"default_creds_{context.target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write(f"# Default Credentials Scan: {target_url}\n")
                    f.write(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n")
                    f.write(f"# Services tested: {', '.join(sorted(tested_services))}\n\n")
                    f.write("\n".join(raw_lines))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[DefaultCreds] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_url,
            findings=findings,
            raw_output="\n".join(raw_lines[:20]),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
            metadata={"services_tested": len(tested_services)},
        )
