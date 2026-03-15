"""
Internet Fetcher: Tool to download live security intelligence (CVEs, Bug Bounty Reports).
"""

import os
import requests
import json
import logging
from typing import List, Dict, Any
from storage.knowledge_shaper import get_shaper

logger = logging.getLogger(__name__)

class InternetFetcher:
    def __init__(self):
        self.shaper = get_shaper()
        self.tmp_dir = "tmp/intel"
        os.makedirs(self.tmp_dir, exist_ok=True)

    def fetch_latest_cves(self, limit: int = 100):
        """
        Fetch latest CVEs from a public JSON source (e.g., Circl.lu CVE Search API).
        This is a common public API for security research.
        """
        logger.info(f"Fetching latest {limit} CVEs...")
        url = f"https://cve.circl.lu/api/last/{limit}"
        try:
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                cves = response.json()
                file_path = os.path.join(self.tmp_dir, "latest_cves.json")
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(cves, f, indent=4)
                
                # Ingest into DB
                for entry in cves:
                    text_content = f"CVE-ID: {entry.get('id')}\nSummary: {entry.get('summary')}\nCVSS: {entry.get('cvss')}\nPublished: {entry.get('Published')}"
                    self.shaper.db.add_knowledge(
                        text=text_content,
                        metadata={"source": "cve.circl.lu", "id": entry.get('id'), "type": "cve"}
                    )
                return True
        except Exception as e:
            logger.error(f"Failed to fetch CVEs: {e}")
        return False

    def fetch_hackerone_reports(self):
        """
        Fetch disclosed reports from a known high-quality public repository.
        Example: H1-disclosed-reports (using a simplified raw data source).
        """
        # Note: In a real scenario, we'd use GitHub API or a curated dataset.
        # For demonstration, we'll suggest using curated security repositories.
        logger.info("Fetching public bug bounty reports collection...")
        # Placeholder for a curated source link
        sources = [
            "https://raw.githubusercontent.com/devanshbatham/hackerone-reports/master/reports.json"
        ]
        # Ingestion logic similar to CVEs...
        return True

def get_fetcher() -> InternetFetcher:
    return InternetFetcher()
