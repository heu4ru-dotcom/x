import os
import json
import re
import logging
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)

KB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "knowledge_base", "product_cve_map.json")

class KnowledgeMapper:
    """
    Enriches validated findings with remediation context and CVEs based on verbatim evidence.
    """
    
    def __init__(self):
        self.kb = self._load_kb()
        
        # Robust Regex Patterns (User Refinement 1)
        self.patterns = {
            "Apache HTTP Server": re.compile(r"\bApache(?:\sHTTP\sServer)?/(\d+\.\d+\.\d+)\b", re.I),
            "OpenSSH": re.compile(r"\bOpenSSH[_/ ](\d+\.\d+p?\d*)\b", re.I)
        }

    def _load_kb(self) -> Dict[str, Any]:
        if not os.path.exists(KB_PATH):
            logger.warning(f"Knowledge base missing at {KB_PATH}")
            return {}
        try:
            with open(KB_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load KB: {e}")
            return {}

    def extract_versioned_product(self, quote: str) -> Optional[Tuple[str, str]]:
        """
        Extract product and version if found in trusted context.
        Returns (product_name, version) or None.
        """
        lines = quote.splitlines()
        for line in lines:
            # Trusted Context (User Refinement 2): Server header or SSH- banner
            is_trusted = "server:" in line.lower() or line.strip().startswith("SSH-")
            
            for product, pattern in self.patterns.items():
                match = pattern.search(line)
                if match:
                    version = match.group(1)
                    # If trusted context or very clear pattern match
                    if is_trusted or len(match.group(0)) > 10: 
                        return product, version
        return None

    def enrich_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Adds remediation and cve_refs to the finding based on verbatim evidence.
        """
        quote = finding.get("verbatim_quote", "")
        if not quote:
            return finding

        match = self.extract_versioned_product(quote)
        if not match:
            # Provide generic cleanup context if no exact product/version
            finding["remediation"] = "Follow standard hardening best practices. Disable unused services and keep systems updated."
            return finding

        product, version = match
        
        # Exact Match Lookup (User Refinement 3)
        product_data = self.kb.get(product, {})
        version_data = product_data.get(version)
        
        if version_data:
            finding["product"] = product
            finding["version"] = version
            finding["cve_refs"] = version_data.get("cves", [])
            finding["notes"] = version_data.get("notes", "")
            finding["remediation"] = version_data.get("remediation", "Update to the latest secure version.")
        else:
            # Product found but version not in KB
            finding["product"] = product
            finding["version"] = version
            finding["cve_refs"] = []
            finding["notes"] = ""
            finding["remediation"] = f"General hardening for {product}. Ensure you are running a supported version."
            
        return finding
