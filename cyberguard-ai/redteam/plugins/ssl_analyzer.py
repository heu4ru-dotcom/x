"""
redteam/plugins/ssl_analyzer.py
SSL/TLS Security Analyzer Plugin.

Analyzes SSL/TLS configuration of a target:
  1. Certificate validity and expiration
  2. Protocol version support (SSLv3, TLS 1.0/1.1/1.2/1.3)
  3. Weak cipher detection
  4. Certificate chain issues

Uses curl/openssl via ToolAdapterBridge for real checks.
MITRE ATT&CK: T1573 (Encrypted Channel)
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
# Weak protocols and ciphers
# ---------------------------------------------------------------------------

WEAK_PROTOCOLS: Dict[str, Dict[str, str]] = {
    "SSLv2": {"severity": "Critical", "risk": "SSLv2 is broken. Fully compromised."},
    "SSLv3": {"severity": "Critical", "risk": "SSLv3 is vulnerable to POODLE attack."},
    "TLSv1.0": {"severity": "High", "risk": "TLS 1.0 is deprecated. Vulnerable to BEAST/CRIME."},
    "TLSv1": {"severity": "High", "risk": "TLS 1.0 is deprecated. Vulnerable to BEAST/CRIME."},
    "TLSv1.1": {"severity": "Medium", "risk": "TLS 1.1 is deprecated since March 2021."},
}

WEAK_CIPHER_PATTERNS: List[Dict[str, str]] = [
    {"pattern": r"RC4", "severity": "High", "risk": "RC4 cipher is broken."},
    {"pattern": r"DES-CBC3", "severity": "High", "risk": "3DES is vulnerable to Sweet32 attack."},
    {"pattern": r"DES-CBC\b", "severity": "Critical", "risk": "Single DES is trivially breakable."},
    {"pattern": r"NULL", "severity": "Critical", "risk": "NULL cipher provides no encryption."},
    {"pattern": r"EXPORT", "severity": "Critical", "risk": "Export ciphers are trivially weak."},
    {"pattern": r"anon", "severity": "Critical", "risk": "Anonymous cipher has no authentication."},
    {"pattern": r"MD5", "severity": "Medium", "risk": "MD5 MAC is cryptographically weak."},
    {"pattern": r"CBC", "severity": "Low", "risk": "CBC mode may be vulnerable to padding oracle attacks."},
]


class SSLAnalyzerPlugin(RedTeamPlugin):
    """Analyzes SSL/TLS configuration for security weaknesses."""

    def name(self) -> str:
        return "ssl_analyzer"

    def category(self) -> str:
        return "network"

    def mitre_ids(self) -> List[str]:
        return ["T1573"]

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
        """Analyze SSL/TLS configuration of the target."""
        t0 = time.time()
        target_host = context.target_host
        target_url = context.base_url or f"https://{target_host}"
        findings: List[RedTeamFinding] = []
        evidence_files: List[str] = []
        raw_output_parts: List[str] = []

        # Get SSL data via openssl or mock
        if context.tool_runner:
            # Get certificate info
            cert_cmd = (
                f'echo | openssl s_client -connect {target_host}:443 '
                f'-servername {target_host} 2>/dev/null | '
                f'openssl x509 -noout -dates -subject -issuer -text 2>/dev/null'
            )
            cert_result = context.tool_runner.run_tool("openssl", cert_cmd, timeout=context.timeout)
            cert_output = cert_result.raw_output

            # Get cipher list
            cipher_cmd = (
                f'echo | openssl s_client -connect {target_host}:443 '
                f'-servername {target_host} 2>/dev/null | '
                f'grep -E "Protocol|Cipher|Session-ID"'
            )
            cipher_result = context.tool_runner.run_tool("openssl", cipher_cmd, timeout=context.timeout)
            cipher_output = cipher_result.raw_output

            ssl_data = cert_output + "\n" + cipher_output
        else:
            ssl_data = context.config.get("_mock_ssl_data", "")

        if not ssl_data:
            return AttackResult(
                outcome=ExecutionOutcome.TOOL_FAILURE,
                plugin_name=self.name(),
                target=target_host,
                error_message="No SSL data available",
                duration_sec=round(time.time() - t0, 3),
            )

        raw_output_parts.append(f"# SSL/TLS Analysis: {target_host}")
        raw_output_parts.append(f"# Timestamp: {datetime.now(timezone.utc).isoformat()}\n")
        raw_output_parts.append(ssl_data)

        # 1. Check certificate expiration
        cert_findings = self._check_certificate(ssl_data, target_host, target_url)
        findings.extend(cert_findings)

        # 2. Check protocol versions
        protocol_findings = self._check_protocols(ssl_data, target_url)
        findings.extend(protocol_findings)

        # 3. Check cipher suites
        cipher_findings = self._check_ciphers(ssl_data, target_url)
        findings.extend(cipher_findings)

        # 4. Check certificate chain issues
        chain_findings = self._check_chain(ssl_data, target_host, target_url)
        findings.extend(chain_findings)

        # Write evidence
        if context.evidence_dir:
            evidence_path = os.path.join(
                context.evidence_dir, f"ssl_analysis_{target_host}.txt"
            )
            try:
                os.makedirs(context.evidence_dir, exist_ok=True)
                with open(evidence_path, "w", encoding="utf-8") as f:
                    f.write("\n".join(raw_output_parts))
                evidence_files.append(evidence_path)
                for finding in findings:
                    finding.evidence_path = evidence_path
            except OSError as e:
                logger.warning(f"[SSLAnalyzer] Could not write evidence: {e}")

        duration = round(time.time() - t0, 3)
        outcome = ExecutionOutcome.SUCCESS if findings else ExecutionOutcome.NO_SIGNAL

        return AttackResult(
            outcome=outcome,
            plugin_name=self.name(),
            target=target_host,
            findings=findings,
            raw_output="\n".join(raw_output_parts[:30]),
            evidence_files=evidence_files,
            duration_sec=duration,
            started_at=datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
        )

    # ------------------------------------------------------------------
    # Analysis methods
    # ------------------------------------------------------------------

    def _check_certificate(self, ssl_data: str, host: str, url: str) -> List[RedTeamFinding]:
        """Check certificate validity and expiration."""
        findings = []

        # Check expiration date
        not_after_match = re.search(
            r'notAfter\s*=\s*(.+?)(?:\n|$)', ssl_data, re.IGNORECASE
        )
        if not not_after_match:
            not_after_match = re.search(
                r'Not After\s*:\s*(.+?)(?:\n|$)', ssl_data, re.IGNORECASE
            )

        if not_after_match:
            expiry_str = not_after_match.group(1).strip()
            try:
                # Try common date formats
                for fmt in [
                    "%b %d %H:%M:%S %Y %Z",
                    "%b  %d %H:%M:%S %Y %Z",
                    "%Y-%m-%dT%H:%M:%S",
                ]:
                    try:
                        expiry = datetime.strptime(expiry_str, fmt)
                        now = datetime.utcnow()
                        days_until = (expiry - now).days

                        if days_until < 0:
                            findings.append(RedTeamFinding(
                                title=f"SSL certificate EXPIRED ({abs(days_until)} days ago)",
                                severity="Critical",
                                finding_type="SSL-Expired",
                                url=url,
                                evidence_snippet=f"Certificate expired: {expiry_str}",
                                mitre_ids=["T1573"],
                                remediation="Renew SSL certificate immediately.",
                                confidence="CONFIRMED",
                            ))
                        elif days_until < 30:
                            findings.append(RedTeamFinding(
                                title=f"SSL certificate expires in {days_until} days",
                                severity="High",
                                finding_type="SSL-Expiring",
                                url=url,
                                evidence_snippet=f"Certificate expires: {expiry_str} ({days_until} days)",
                                mitre_ids=["T1573"],
                                remediation="Renew SSL certificate before expiration.",
                                confidence="CONFIRMED",
                            ))
                        break
                    except ValueError:
                        continue
            except Exception:
                pass

        # Check self-signed
        if "self-signed" in ssl_data.lower() or "self signed" in ssl_data.lower():
            findings.append(RedTeamFinding(
                title="Self-signed SSL certificate detected",
                severity="High",
                finding_type="SSL-SelfSigned",
                url=url,
                evidence_snippet="Certificate appears to be self-signed.",
                mitre_ids=["T1573"],
                remediation="Replace with a certificate from a trusted CA.",
                confidence="CONFIRMED",
            ))

        return findings

    def _check_protocols(self, ssl_data: str, url: str) -> List[RedTeamFinding]:
        """Check for weak protocol versions."""
        findings = []
        found_protocols = set()

        # Process longest protocol names first so TLSv1.0/TLSv1.1 are matched
        # before the shorter TLSv1 alias
        sorted_protocols = sorted(WEAK_PROTOCOLS.keys(), key=len, reverse=True)

        for protocol in sorted_protocols:
            info = WEAK_PROTOCOLS[protocol]

            # Use word-boundary regex to avoid TLSv1 matching TLSv1.2/TLSv1.3
            # Escape dots in protocol names for regex
            escaped = re.escape(protocol)
            pattern = rf'{escaped}(?![.\d])'  # Negative lookahead: no dot or digit after

            if re.search(pattern, ssl_data, re.IGNORECASE):
                # Skip if a more specific version already found (TLSv1.0 covers TLSv1)
                if protocol == "TLSv1" and "TLSv1.0" in found_protocols:
                    continue

                # Verify it's not mentioned as "not supported"
                not_supported = re.search(
                    rf'{escaped}(?![.\d]).*?(not supported|disabled|rejected)',
                    ssl_data, re.IGNORECASE,
                )
                if not not_supported:
                    found_protocols.add(protocol)
                    findings.append(RedTeamFinding(
                        title=f"Weak SSL/TLS protocol: {protocol}",
                        severity=info["severity"],
                        finding_type="SSL-WeakProtocol",
                        url=url,
                        evidence_snippet=info["risk"],
                        mitre_ids=["T1573"],
                        remediation=f"Disable {protocol}. Use TLS 1.2 or TLS 1.3 only.",
                        confidence="LIKELY",
                    ))

        return findings

    def _check_ciphers(self, ssl_data: str, url: str) -> List[RedTeamFinding]:
        """Check for weak cipher suites."""
        findings = []
        seen_ciphers = set()

        for cipher_info in WEAK_CIPHER_PATTERNS:
            pattern = cipher_info["pattern"]
            if re.search(pattern, ssl_data, re.IGNORECASE):
                cipher_key = cipher_info["pattern"]
                if cipher_key not in seen_ciphers:
                    seen_ciphers.add(cipher_key)
                    findings.append(RedTeamFinding(
                        title=f"Weak cipher detected: {pattern}",
                        severity=cipher_info["severity"],
                        finding_type="SSL-WeakCipher",
                        url=url,
                        evidence_snippet=cipher_info["risk"],
                        mitre_ids=["T1573"],
                        remediation=(
                            f"Disable {pattern} ciphers. Use AEAD ciphers "
                            f"(AES-GCM, ChaCha20-Poly1305) only."
                        ),
                        confidence="CONFIRMED",
                    ))

        return findings

    def _check_chain(self, ssl_data: str, host: str, url: str) -> List[RedTeamFinding]:
        """Check certificate chain issues."""
        findings = []

        # Check for hostname mismatch
        cn_match = re.search(r'subject.*?CN\s*=\s*([^\n/,]+)', ssl_data, re.IGNORECASE)
        if cn_match:
            cn = cn_match.group(1).strip().lower()
            host_lower = host.lower()
            if cn != host_lower and not cn.startswith("*."):
                # Check if wildcard covers this host
                if not (cn.startswith("*.") and host_lower.endswith(cn[1:])):
                    findings.append(RedTeamFinding(
                        title=f"SSL certificate CN mismatch: {cn} ≠ {host}",
                        severity="High",
                        finding_type="SSL-Mismatch",
                        url=url,
                        evidence_snippet=f"Certificate CN '{cn}' does not match host '{host}'.",
                        mitre_ids=["T1573"],
                        remediation="Obtain a certificate that matches the server hostname.",
                        confidence="CONFIRMED",
                    ))

        return findings
