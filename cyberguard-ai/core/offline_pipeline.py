import os
import json
import logging
from typing import Dict, Any, List
from core.tools import get_adapter
from core.validator import verify_observation, classify_confidence
from core.report_generator import generate_report

logger = logging.getLogger(__name__)

class OfflinePipeline:
    """
    Thin glue layer to run the parsing/validation pipeline offline.
    Reuses production components without executing tools.
    """
    
    def __init__(self, pack_dir: str):
        self.pack_dir = pack_dir
        self.raw_dir = os.path.join(pack_dir, "raw_outputs")

    def run_parsing(self) -> List[Dict[str, Any]]:
        """
        Parses all raw files into observations using adapters.
        Mapping: nmap in filename -> NmapAdapter, curl/http -> CurlAdapter.
        """
        observations = []
        if not os.path.exists(self.raw_dir):
            return observations

        for filename in os.listdir(self.raw_dir):
            raw_path = os.path.join(self.raw_dir, filename)
            if not os.path.isfile(raw_path):
                continue

            # Explicit Mapping (User Refinement 3)
            adapter_name = None
            if "nmap" in filename.lower():
                adapter_name = "nmap"
            elif "curl" in filename.lower() or "http" in filename.lower():
                adapter_name = "curl"

            if not adapter_name:
                continue

            adapter = get_adapter(adapter_name)
            if not adapter:
                continue

            try:
                with open(raw_path, "r", encoding="utf-8") as f:
                    stdout = f.read()
                
                # We use rel_path for raw_ref as expected by production
                rel_raw_path = os.path.join("raw_outputs", filename)
                raw_parsed = adapter.parse(self.pack_dir, rel_raw_path, stdout)
                
                # Normalize to Observation Schema (Step 1 parity)
                for item in raw_parsed:
                    norm_obs = {
                        "observation_type": item.get("type"),
                        "subject": "service" if item.get("type") == "PORT_OPEN" else "web_server",
                        "key": "proto" if item.get("type") == "PORT_OPEN" else "header_or_status",
                        "value": item.get("data"),
                        "raw_ref": {
                            "file_path": rel_raw_path.replace("\\", "/"), # Normalize for all OS
                            "line_start": item.get("raw_ref", {}).get("line_start"),
                            "line_end": item.get("raw_ref", {}).get("line_end")
                        },
                        "schema_version": 1
                    }
                    observations.append(norm_obs)
            except Exception as e:
                logger.error(f"Offline parsing failed for {filename}: {e}")

        return observations

    def run_validation(self, observations: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Validates observations against disk and assigns confidence.
        """
        validated_findings = []
        counts_by_type = {}
        counts_by_confidence = {"CONFIRMED": 0, "LIKELY": 0, "UNCONFIRMED": 0}

        for obs in observations:
            obs_type = obs.get("observation_type", "UNKNOWN")
            counts_by_type[obs_type] = counts_by_type.get(obs_type, 0) + 1

            ok, quote, reason = verify_observation(self.pack_dir, obs)
            if ok:
                confidence = classify_confidence(obs_type, quote, obs.get("value"))
                counts_by_confidence[confidence] += 1
                validated_findings.append({
                    "observation": obs,
                    "confidence": confidence,
                    "quote": quote
                })

        return {
            "findings": validated_findings,
            "counts": {
                "by_type": counts_by_type,
                "by_confidence": counts_by_confidence
            }
        }

    def generate_report_summary(self, findings: List[Dict[str, Any]], target: str = "offline_target") -> Dict[str, Any]:
        """
        Runs the report generator in memory and returns structured results.
        Reuses generate_report from core.report_generator.
        """
        # Passing validated findings enriched with quotes
        structured = []
        for f in findings:
            item = dict(f["observation"])
            item["verbatim_quote"] = f.get("quote", "")
            structured.append(item)
            
        report = generate_report("", target, structured_findings=structured)
        return report
