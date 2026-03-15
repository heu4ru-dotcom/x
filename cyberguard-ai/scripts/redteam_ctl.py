#!/usr/bin/env python3
"""
scripts/redteam_ctl.py
CyberGuard-AI Red Team Control CLI.

Usage:
    python scripts/redteam_ctl.py --target http://example.com --output report.pdf
    python scripts/redteam_ctl.py --target http://example.com --category web
    python scripts/redteam_ctl.py --list-plugins
"""

import argparse
import os
import sys
import logging
import time
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from redteam.orchestrator import Orchestrator, Campaign, CampaignStep, ScopeConfig
from redteam.plugin_registry import PluginRegistry
from redteam.redteam_report import build_report_contract, generate_pdf

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("RedTeamCTL")

def main():
    parser = argparse.ArgumentParser(description="CyberGuard-AI Red Team Control")
    parser.add_argument("--target", help="Target URL or IP (e.g. http://127.0.0.1:5000)")
    parser.add_argument("--output", help="Output PDF report path (e.g. redteam_report.pdf)")
    parser.add_argument("--category", help="Filter plugins by category (web, network, recon, auth)")
    parser.add_argument("--list-plugins", action="store_true", help="List all available plugins")
    parser.add_argument("--timeout", type=int, default=60, help="Default timeout per plugin (seconds)")
    parser.add_argument("--interactive", action="store_true", help="Interactive confirmation for each step")

    args = parser.parse_args()

    # 1. Initialize Registry and load plugins
    registry = PluginRegistry()
    count = registry.register_builtins()
    
    if args.list_plugins:
        print(f"\n[+] Available Red Team Plugins ({count}):")
        print("-" * 60)
        for p in registry.list_all():
            print(f"  - {p.name():<25} | {p.category():<10} | {', '.join(p.mitre_ids())}")
        print("-" * 60)
        return

    if not args.target:
        parser.print_help()
        return

    # 2. Setup Orchestrator
    orchestrator = Orchestrator(registry=registry)
    
    # 3. Create Campaign
    plugins_to_run = registry.list_all()
    if args.category:
        plugins_to_run = [p for p in plugins_to_run if p.category() == args.category]
        if not plugins_to_run:
            logger.error(f"No plugins found for category: {args.category}")
            return

    logger.info(f"Starting Red Team Campaign against {args.target}")
    logger.info(f"Selected {len(plugins_to_run)} plugins")

    campaign = Campaign(
        name=f"redteam_{int(time.time())}",
        target=args.target,
        scope=ScopeConfig(
            allowed_targets=[args.target],
            max_requests_per_minute=120
        ),
        steps=[CampaignStep(plugin_name=p.name()) for p in plugins_to_run]
    )

    # 4. Schedule and Run
    orchestrator.schedule(campaign)
    
    logger.info("Running campaign steps...")
    success = orchestrator.run(campaign.name)

    if not success:
        logger.error("Campaign failed to complete correctly.")
        return

    # 5. Summary
    total_findings = len(campaign.findings)
    logger.info(f"Campaign completed! Found {total_findings} items.")
    
    for f in campaign.findings:
        print(f"  - [{f.severity.upper()}] {f.title}")

    # 6. Generate Report
    if args.output:
        logger.info(f"Generating PDF report: {args.output}")
        try:
            contract_dict = build_report_contract(campaign)
            generate_pdf(contract_dict, args.output)
            logger.info(f"Successfully saved report to {os.path.abspath(args.output)}")
        except Exception as e:
            logger.error(f"Failed to generate PDF: {e}")

if __name__ == "__main__":
    main()
