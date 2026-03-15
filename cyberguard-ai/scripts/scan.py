#!/usr/bin/env python3
"""
scripts/scan.py
CyberGuard-AI Unified Scan CLI.

Single entry point for all scan profiles.

Usage:
    python scripts/scan.py --target http://example.com                        # Core profile (default)
    python scripts/scan.py --target http://example.com --profile quick
    python scripts/scan.py --target http://example.com --profile deep
    python scripts/scan.py --target http://example.com --profile adversarial --consent
    python scripts/scan.py --target http://example.com --output report.pdf
    python scripts/scan.py --list-profiles
    python scripts/scan.py --list-plugins
"""

import argparse
import os
import sys
import logging

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.scan_profiles import (
    ScanProfile,
    get_profile_spec,
    get_plugins_for_profile,
    resolve_profile,
)
from core.unified_scan_engine import UnifiedScanEngine
from redteam.plugin_registry import PluginRegistry

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("CyberGuard-Scan")


def main():
    parser = argparse.ArgumentParser(
        description="CyberGuard-AI — Unified Security Scan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scripts/scan.py --target http://example.com
  python scripts/scan.py --target http://example.com --profile deep --output report.pdf
  python scripts/scan.py --target http://example.com --profile adversarial --consent
  python scripts/scan.py --list-profiles
        """,
    )
    parser.add_argument("--target", help="Target URL or IP")
    parser.add_argument(
        "--profile",
        default="core",
        help="Scan profile: quick, core, deep, adversarial (default: core)",
    )
    parser.add_argument("--output", help="Output PDF report path")
    parser.add_argument(
        "--consent",
        action="store_true",
        help="Explicit consent for adversarial profile",
    )
    parser.add_argument("--list-profiles", action="store_true", help="List all profiles")
    parser.add_argument("--list-plugins", action="store_true", help="List all plugins")

    args = parser.parse_args()

    # --- List profiles ---
    if args.list_profiles:
        print("\n[+] Available Scan Profiles:")
        print("-" * 70)
        for p in ScanProfile:
            spec = get_profile_spec(p)
            consent_flag = " [REQUIRES CONSENT]" if spec.requires_consent else ""
            print(f"  {p.value:<14} | ~{spec.estimated_minutes} min | {spec.description_en}{consent_flag}")
            plugins = get_plugins_for_profile(p)
            print(f"                 | plugins: {', '.join(plugins)}")
            print()
        print("-" * 70)
        return

    # --- List plugins ---
    if args.list_plugins:
        reg = PluginRegistry()
        count = reg.register_builtins()
        print(f"\n[+] Available Plugins ({count}):")
        print("-" * 60)
        for p in reg.list_all():
            print(f"  {p.name():<25} | {p.category():<10} | {', '.join(p.mitre_ids())}")
        print("-" * 60)
        return

    if not args.target:
        parser.print_help()
        return

    # --- Resolve profile ---
    profile = resolve_profile(args.profile)
    spec = get_profile_spec(profile)

    logger.info(f"Profile: {profile.value} — {spec.description_en}")
    logger.info(f"Target: {args.target}")
    logger.info(f"Plugins: {', '.join(spec.plugins)}")

    # --- Phase callbacks ---
    def on_phase_start(phase, target):
        logger.info(f"▶ Phase: {phase}")

    def on_phase_end(phase, target, findings):
        logger.info(f"✓ Phase: {phase} — {len(findings)} findings")

    def on_finding(finding):
        print(f"  [{finding.severity.upper()}] {finding.title}")

    # --- Run ---
    engine = UnifiedScanEngine(
        on_phase_start=on_phase_start,
        on_phase_end=on_phase_end,
        on_finding=on_finding,
    )

    result = engine.run(
        target=args.target,
        profile=profile,
        adversarial_consent=args.consent,
        user_role="admin",  # CLI assumes admin role
    )

    # --- Summary ---
    print()
    logger.info(f"Scan completed: {result.status}")
    logger.info(f"Risk level: {result.risk_level}")
    logger.info(f"Total findings: {result.total_findings}")
    logger.info(f"Phases: {', '.join(result.phases_executed)}")

    if result.errors:
        for err in result.errors:
            logger.error(f"Error: {err}")

    # --- Generate report ---
    if args.output and result.total_findings > 0:
        logger.info(f"Generating PDF report: {args.output}")
        try:
            from redteam.redteam_report import generate_pdf

            contract = result.to_report_contract()
            generate_pdf(contract, args.output)
            logger.info(f"Report saved: {os.path.abspath(args.output)}")
        except Exception as e:
            logger.error(f"Failed to generate PDF: {e}")
    elif args.output:
        logger.info("No findings to report.")


if __name__ == "__main__":
    main()
