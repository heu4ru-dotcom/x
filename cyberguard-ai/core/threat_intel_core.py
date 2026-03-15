import json
import logging
import requests
from datetime import datetime
from typing import Any, Dict, List, Optional
from storage.database import Database

logger = logging.getLogger(__name__)

class ThreatIntelCore:
    """Orchestrates ingestion, normalization, and querying of open threat intelligence."""

    def __init__(self, db: Optional[Database] = None):
        self.db = db or Database()

    # --- Orchestration ---

    def sync_all(self) -> Dict[str, Any]:
        """Syncs all supported open threat intelligence sources."""
        results = {
            "cisa_kev": {"count": 0, "status": "pending"},
            "nvd_cve": {"count": 0, "status": "pending"},
            "mitre_attack": {"count": 0, "status": "pending"},
            "owasp": {"count": 0, "status": "pending"}
        }

        # CISA KEV
        try:
            kev_records = self.fetch_cisa_kev()
            self.db.upsert_threat_intel(kev_records)
            results["cisa_kev"] = {"count": len(kev_records), "status": "success"}
        except Exception as e:
            logger.warning(f"THREAT_INTEL_SYNC_FAILURE: CISA KEV failed: {e}")
            results["cisa_kev"]["status"] = "failed"

        # NVD CVE (Recent)
        try:
            nvd_records = self.fetch_nvd_recent()
            self.db.upsert_threat_intel(nvd_records)
            results["nvd_cve"] = {"count": len(nvd_records), "status": "success"}
        except Exception as e:
            logger.warning(f"THREAT_INTEL_SYNC_FAILURE: NVD CVE failed: {e}")
            results["nvd_cve"]["status"] = "failed"

        # MITRE ATT&CK
        try:
            attack_records = self.fetch_mitre_attack()
            self.db.upsert_threat_intel(attack_records)
            results["mitre_attack"] = {"count": len(attack_records), "status": "success"}
        except Exception as e:
            logger.warning(f"THREAT_INTEL_SYNC_FAILURE: MITRE ATT&CK failed: {e}")
            results["mitre_attack"]["status"] = "failed"

        # OWASP
        try:
            owasp_records = self.get_owasp_mappings()
            self.db.upsert_threat_intel(owasp_records)
            results["owasp"] = {"count": len(owasp_records), "status": "success"}
        except Exception as e:
            logger.warning(f"THREAT_INTEL_SYNC_FAILURE: OWASP failed: {e}")
            results["owasp"]["status"] = "failed"

        return results

    # --- Normalization Core ---

    def _normalize_record(self, raw: Dict[str, Any], source: str) -> Optional[Dict[str, Any]]:
        """
        Centrally normalizes raw record into canonical schema.
        Enforces types, handles missing data, and maps severity.
        """
        try:
            # Deterministic, source-stable ID requirement
            record_id = raw.get("record_id")
            if not record_id:
                logger.warning(f"THREAT_INTEL_NORMALIZATION_WARN: Missing record_id in {source} record. Skipping.")
                return None

            # Helper for list-like fields (ensure strict JSON arrays)
            def to_list(val: Any) -> List[str]:
                if val is None: return []
                if isinstance(val, list): return [str(x) for x in val if x]
                return [str(val)] if val else []

            # Severity Mapping
            raw_severity = str(raw.get("severity") or "").lower()
            severity_map = {
                "critical": "Critical",
                "high": "High",
                "medium": "Medium",
                "low": "Low",
                "informational": "Informational",
                "info": "Informational"
            }
            normalized_severity = severity_map.get(raw_severity)
            if not normalized_severity and raw_severity:
                # Custom logic for numeric or unknown scales if needed
                normalized_severity = None 

            return {
                "record_id": str(record_id),
                "source": str(raw.get("source") or source),
                "record_type": str(raw.get("record_type") or "vulnerability"),
                "title": str(raw.get("title") or "Untitled"),
                "summary": str(raw.get("summary") or ""),
                "severity": normalized_severity,
                "tags": to_list(raw.get("tags")),
                "references": to_list(raw.get("references")),
                "cve_ids": to_list(raw.get("cve_ids")),
                "cwe_ids": to_list(raw.get("cwe_ids")),
                "attack_techniques": to_list(raw.get("attack_techniques")),
                "known_exploited": bool(raw.get("known_exploited")),
                "published_at": raw.get("published_at"),
                "updated_at": raw.get("updated_at"),
                "raw_payload": raw.get("raw_payload") or raw
            }
        except Exception as e:
            logger.warning(f"THREAT_INTEL_NORMALIZATION_ERROR: Failed to normalize {source} record: {e}")
            return None

    # --- Source Helpers ---

    def fetch_cisa_kev(self) -> List[Dict[str, Any]]:
        """Fetches and normalizes CISA Known Exploited Vulnerabilities (KEV)."""
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            resp = requests.get(url, timeout=30)
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:
            logger.warning(f"THREAT_INTEL_FETCH_ERROR: CISA KEV fetch failed: {e}")
            return []
        
        normalized = []
        for v in data.get("vulnerabilities", []):
            cve_id = v.get("cveID")
            if not cve_id: continue
            
            raw_rec = {
                "record_id": f"cisa_kev:{cve_id}",
                "source": "CISA KEV",
                "record_type": "vulnerability",
                "title": v.get("vulnerabilityName"),
                "summary": v.get("shortDescription"),
                "severity": "High", 
                "tags": ["exploited", "cisa_kev"],
                "references": [v.get("notes")] if v.get("notes") else [],
                "cve_ids": [cve_id],
                "cwe_ids": [v.get("cwes")] if v.get("cwes") else [],
                "known_exploited": True,
                "published_at": v.get("dateAdded"),
                "updated_at": v.get("dueDate"),
                "raw_payload": v
            }
            norm = self._normalize_record(raw_rec, "CISA KEV")
            if norm: normalized.append(norm)

        return normalized

    def fetch_nvd_recent(self) -> List[Dict[str, Any]]:
        """Fetches and normalizes a bounded subset of recent NVD CVEs (Mocked in Step 1)."""
        normalized = []
        # Sample for verification
        sample_raw = {
            "record_id": "nvd:CVE-2024-1234",
            "source": "NVD",
            "title": "Sample CVE",
            "summary": "Sample recent CVE for Step 2.",
            "severity": "medium",
            "tags": ["recent"],
            "cve_ids": "CVE-2024-1234", # Testing scalar-to-list conversion
            "cwe_ids": ["CWE-79"],
            "published_at": datetime.now().isoformat()
        }
        norm = self._normalize_record(sample_raw, "NVD")
        if norm: normalized.append(norm)
        return normalized

    def fetch_mitre_attack(self) -> List[Dict[str, Any]]:
        """Fetches and normalizes essential MITRE ATT&CK techniques."""
        url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
        try:
            resp = requests.get(url, timeout=60)
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:
            logger.warning(f"THREAT_INTEL_FETCH_ERROR: MITRE ATT&CK fetch failed: {e}")
            return []
        
        normalized = []
        for obj in data.get("objects", []):
            if obj.get("type") != "attack-pattern": continue
            
            external_id = next((ref.get("external_id") for ref in obj.get("external_references", []) if ref.get("source_name") == "mitre-attack"), None)
            if not external_id: continue
            
            raw_rec = {
                "record_id": f"mitre:{external_id}",
                "source": "MITRE ATT&CK",
                "record_type": "technique",
                "title": obj.get("name"),
                "summary": obj.get("description"),
                "severity": "info",
                "tags": obj.get("x_mitre_platforms", []),
                "references": [ref.get("url") for ref in obj.get("external_references", []) if ref.get("url")],
                "attack_techniques": [external_id],
                "published_at": obj.get("created"),
                "updated_at": obj.get("modified"),
                "raw_payload": obj
            }
            norm = self._normalize_record(raw_rec, "MITRE ATT&CK")
            if norm: normalized.append(norm)
        return normalized

    def get_owasp_mappings(self) -> List[Dict[str, Any]]:
        """Returns static OWASP reference mapping data."""
        mappings = [
            {
                "record_id": "owasp:2021:a01",
                "source": "OWASP",
                "record_type": "category",
                "title": "A01:2021-Broken Access Control",
                "severity": "high",
                "cwe_ids": ["CWE-200", "CWE-201", "CWE-352"],
                "published_at": "2021-09-01T00:00:00Z"
            }
        ]
        return [self._normalize_record(m, "OWASP") for m in mappings if m]

    # --- Query Helpers ---

    def query_intel(self, filters: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Unified entry point for querying normalized intel."""
        return self.db.query_threat_intel(filters)

    def query_by_cve(self, cve_id: str) -> List[Dict[str, Any]]:
        return self.query_intel({"cve_id": cve_id})

    def query_by_cwe(self, cwe_id: str) -> List[Dict[str, Any]]:
        return self.query_intel({"cwe_id": cwe_id})

    def query_by_attack_technique(self, technique_id: str) -> List[Dict[str, Any]]:
        return self.query_intel({"attack_technique": technique_id})

    def query_by_exploited(self) -> List[Dict[str, Any]]:
        return self.query_intel({"known_exploited": True})

    def query_by_source(self, source: str) -> List[Dict[str, Any]]:
        return self.query_intel({"source": source})

if __name__ == "__main__":
    # Quick manual check
    logging.basicConfig(level=logging.INFO)
    core = ThreatIntelCore()
    # stats = core.sync_all() 
    # print(json.dumps(stats, indent=2))

if __name__ == "__main__":
    # Quick manual check
    logging.basicConfig(level=logging.INFO)
    core = ThreatIntelCore()
    # stats = core.sync_all() 
    # print(json.dumps(stats, indent=2))
