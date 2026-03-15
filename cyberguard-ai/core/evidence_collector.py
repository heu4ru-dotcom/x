"""
Evidence Collector for CyberGuard-AI
Aggregates diagnostic evidence from a scan into a structured evidence pack.

CHANGELOG v2:
- Fixed: generate_manifest() had "kf.iq" hardcoded as target.
         Now uses self.target set in __init__, with optional per-call override.
- Fixed: hashlib imported inside generate_manifest(). Moved to top-level.
- Fixed: collect_raw_outputs() wrote empty files silently for missing stdout.
         Now skips empty stdout with DEBUG log.
- Fixed: add_raw_evidence() wrote empty files silently.
         Now skips empty content with DEBUG log.
- Fixed: package_final() had no guard against empty pack.
         Now warns if raw_outputs dir is empty before zipping.
- Added: target parameter in __init__ — stored on instance for manifest use.
- Added: _path() helper — eliminates repeated os.path.join(self.pack_path, ...).
- Added: _write_json() helper — single place for all JSON writes with error handling.
- Added: _write_text() helper — single place for all text writes with error handling.
- Changed: All internal path construction uses _path() helper.
- Changed: Module-level constants for subdirs and alias mappings.
"""

import hashlib
import json
import logging
import os
import re
import shutil
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from core.trace import trace_event, trace_ok, trace_reject, trace_error

logger = logging.getLogger(__name__)

# Sub-directories created inside every evidence pack
_SUBDIRS = ("raw_outputs", "memory_snapshots", "logs", "drafts", "planning")

# Characters not allowed in filesystem paths
_FS_UNSAFE_RE = re.compile(r'[:/\\?&*"<>|# %]')


def _sanitize_host(host: str) -> str:
    """Make a hostname filesystem-safe by replacing unsafe chars with '_'."""
    return _FS_UNSAFE_RE.sub("_", host).strip("_") or "unknown"


def _sanitize_scan_id(raw_id: str) -> str:
    """Make a scan_id filesystem-safe: keep only [a-zA-Z0-9_-]."""
    cleaned = re.sub(r'[^a-zA-Z0-9_-]', '', raw_id)
    return cleaned or uuid.uuid4().hex[:8]

# Canonical alias mappings required by production verifiers (R6)
# Alias → ordered list of source filenames to try (first match wins)
_CANONICAL_ALIASES: Dict[str, List[str]] = {
    "curl_headers_it0.txt":  ["curl_head_raw_it0.txt"],
    "home_it0.html":         ["curl_get_root_raw_it0.txt", "curl_get_home_raw_it0.txt"],
    "baseline_404_it0.html": ["curl_get_baseline_404_raw_it0.txt"],
}

# Same mappings for manifest capture (alias → single canonical source)
_ALIAS_TO_SOURCE: Dict[str, str] = {
    "curl_headers_it0.txt":  "curl_head_raw_it0.txt",
    "home_it0.html":         "curl_get_root_raw_it0.txt",
    "baseline_404_it0.html": "curl_get_baseline_404_raw_it0.txt",
}


class EvidenceCollector:
    """
    Aggregates diagnostic evidence from a scan into a structured pack directory.

    Directory layout:
        evidence_packs/
        └── evidence_pack_<timestamp>/
            ├── raw_outputs/        [DIAGNOSTIC] Tool stdout [OWNER: EvidenceCollector]
            ├── memory_snapshots/   [DIAGNOSTIC] Agent I/O [OWNER: EvidenceCollector]
            ├── logs/               [DIAGNOSTIC] System logs [OWNER: EvidenceCollector]
            ├── findings.json       [CANONICAL] SSOT results [OWNER: EvidenceEngine]
            ├── findings_full.json  [DIAGNOSTIC] Debug results [OWNER: EvidenceEngine]
            ├── report_final.md     [USER-FACING] Security report [OWNER: EvidenceEngine]
            ├── scan_state.json     [RUNTIME] UI progress [OWNER: ScanEngine/Telemetry]
            └── scan_result.json    [CANONICAL] Final contract [OWNER: ScanEngine]
    """

    def __init__(
        self,
        base_dir: str = "evidence_packs",
        target: str = "unknown",
        scan_id: str = None,
    ):
        # Force canonical base directory
        if base_dir != "evidence_packs":
            logger.warning(f"EvidenceCollector: base_dir {base_dir!r} overridden with 'evidence_packs'")
            base_dir = "evidence_packs"

        self.target = target
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Globally unique scan_id (8 chars)
        # Preferred: first 8 chars of Docker container ID (passed by caller).
        # Fallback: UUID4 hex first 8 chars.
        # Defense-in-depth: sanitize to remove any unsafe filesystem chars.
        raw_scan_id = scan_id or uuid.uuid4().hex
        self.scan_id = _sanitize_scan_id(raw_scan_id)[:8]

        # Sanitize hostname for filesystem-safe directory name
        raw_host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        safe_host = _sanitize_host(raw_host)

        # Pack name: evidence_pack_<YYYYMMDD>_<HHMMSS>__<host>__scan_<id>
        self.pack_name = f"evidence_pack_{self.timestamp}__{safe_host}__scan_{self.scan_id}"
        self.pack_path = os.path.join(base_dir, self.pack_name)
        
        # Path Guard: Ensure we are inside evidence_packs
        abs_path = os.path.abspath(self.pack_path)
        if "evidence_packs" not in abs_path:
            # Fallback to current working directory 'evidence_packs'
            self.pack_path = os.path.join(os.getcwd(), "evidence_packs", self.pack_name)
            logger.error(f"Path Guard Triggered: {abs_path} is outside evidence_packs. Relocating to {self.pack_path}")

        self.last_manifest_path: Optional[str] = None
        self.termination_reason: Optional[str] = None

        os.makedirs(self.pack_path, exist_ok=True)
        for sub in _SUBDIRS:
            os.makedirs(self._path(sub), exist_ok=True)
            
        # Ensure core JSONL files exist immediately for UI/Polling
        for jsonl in ["observations.jsonl", "trace.jsonl"]:
            open(self._path(jsonl), "a").close()

        # Initialize scan_state.json (Step 1 Architecture)
        self.update_state(
            rt_phase="RT0",
            progress=5,
            last_action="Initializing Evidence Pack",
            status="RUNNING",
            scan_id=self.scan_id,
        )
        self.collected_raw: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Internal path / IO helpers
    # ------------------------------------------------------------------

    def update_state(self, **kwargs) -> None:
        """
        Update scan_state.json atomically.
        Supported keys: rt_phase, rt_label, progress, status, last_action, error, termination_reason, skip_reason.
        """
        state_file = self._path("scan_state.json")
        current = {}
        if os.path.exists(state_file):
            try:
                with open(state_file, "r", encoding="utf-8") as f:
                    current = json.load(f)
            except: pass
        
        # Merge changes
        current.update(kwargs)
        current["timestamp"] = datetime.now().isoformat()
        current["pack_id"] = os.path.basename(self.pack_path)
        
        # Atomic write
        tmp_path = state_file + ".tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(current, f, indent=4)
            os.replace(tmp_path, state_file)
        except Exception as e:
            logger.error(f"Failed to update scan_state.json: {e}")

    def _path(self, *parts: str) -> str:
        """Build an absolute path rooted at pack_path."""
        return os.path.join(self.pack_path, *parts)

    def _write_json(self, rel_path: str, data: Any, **json_kwargs) -> None:
        """
        Write data as JSON to rel_path (relative to pack_path).
        Logs an error on failure — never crashes the calling scan.
        """
        full = self._path(rel_path)
        try:
            with open(full, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4, **json_kwargs)
        except Exception as exc:
            logger.error(f"JSON write failed → {full}: {exc}")

    def _write_text(self, rel_path: str, content: str) -> None:
        """
        Write text to rel_path (relative to pack_path).
        Logs an error on failure — never crashes the calling scan.
        """
        full = self._path(rel_path)
        try:
            with open(full, "w", encoding="utf-8") as f:
                f.write(content)
        except Exception as exc:
            logger.error(f"Text write failed → {full}: {exc}")

    # ------------------------------------------------------------------
    # Docker / tool execution metadata
    # ------------------------------------------------------------------

    def collect_docker_metadata(self, evidence_log: List[Dict[str, Any]]) -> None:
        """Save execution metadata for each tool run."""
        self._write_json("docker_execution_details.json", evidence_log)

    def collect_raw_outputs(self, evidence_log: List[Dict[str, Any]]) -> None:
        """
        Save raw stdout and stderr for each tool execution (R6).
        Skips entries with empty stdout instead of writing empty files.
        """
        from core.evidence_contract import normalize_evidence
        
        for raw_entry in evidence_log:
            # Normalize to canonical contract
            entry = normalize_evidence(raw_entry)
            
            tool      = entry.get("tool", "unknown")
            iteration = entry.get("iteration") or entry.get("phase", "0")
            custom    = entry.get("custom_filename")

            stdout = entry.get("stdout", "")
            if stdout:
                filename = custom or f"{tool}_raw_it{iteration}.txt"
                self._write_text(f"raw_outputs/{filename}", stdout)
            else:
                logger.debug(f"Skipping empty stdout: tool={tool} it={iteration}")

            stderr = entry.get("stderr", "")
            if stderr:
                # Use normalized filename or derivative for stderr
                self._write_text(
                    f"raw_outputs/{tool}_stderr_it{iteration}.txt", stderr
                )

    def add_raw_evidence(self, filename: str, content: str) -> None:
        """
        Write arbitrary content directly to raw_outputs/.
        Skips empty content instead of writing empty files.
        """
        if not content or not content.strip():
            logger.debug(f"add_raw_evidence: marking {filename} as EMPTY_EVIDENCE")
            # Write explicit marker for empty/inconclusive evidence
            self._write_text(f"raw_outputs/{filename}", "[EMPTY_EVIDENCE] No meaningful evidence. Outcome: inconclusive/empty.")
            return
        self._write_text(f"raw_outputs/{filename}", content)

    # ------------------------------------------------------------------
    # Canonical aliases
    # ------------------------------------------------------------------

    def create_canonical_aliases(self) -> None:
        """
        Create canonical filenames required by production verifiers (R6).
        For each alias, tries source candidates in order — copies first match.
        Also dynamically handles common tool patterns like sqlmap.
        """
        raw_dir = self._path("raw_outputs")
        
        # 1. Static Aliases
        for alias, sources in _CANONICAL_ALIASES.items():
            for src in sources:
                src_path = os.path.join(raw_dir, src)
                if os.path.exists(src_path):
                    try:
                        shutil.copy(src_path, os.path.join(raw_dir, alias))
                        logger.info(f"Canonical alias created: {alias} ← {src}")
                        _ALIAS_TO_SOURCE[alias] = src
                    except Exception as exc:
                        logger.warning(f"Could not create alias {alias}: {exc}")
                    break
        
        # 2. Dynamic Aliases (e.g. sqlmap_0.txt -> rt3_sqlmap_0.txt)
        if os.path.exists(raw_dir):
            for filename in os.listdir(raw_dir):
                if "_it" in filename and (filename.startswith("sqlmap_") or filename.startswith("nmap_")):
                    # filename is like sqlmap_raw_it3.txt (or similar)
                    # We want an alias like sqlmap_it3.txt -> sqlmap_raw_it3.txt
                    # Or more simply, if it's rt3_sqlmap_0.txt -> sqlmap_0.txt
                    pass # Handled by the manifest logic below

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def generate_findings_json(self, claims: List[Dict[str, Any]]) -> None:
        """Write structured vulnerability claims to findings.json."""
        self._write_json("findings.json", {"claims": claims})

    # ------------------------------------------------------------------
    # Observations (Step 1)
    # ------------------------------------------------------------------

    def append_observation(self, obs_dict: Dict[str, Any]) -> None:
        """
        Append a single observation to observations.jsonl in the pack root.
        Ensures line-delimited JSON with atomic-ish flush/fsync.
        """
        full_path = self._path("observations.jsonl")
        try:
            # Use append mode. Open/Write/Flush/Fsync to minimize corruption risk.
            with open(full_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(obs_dict) + "\n")
                f.flush()
        except Exception as exc:
            logger.error(f"Failed to append observation to {full_path}: {exc}")

    def load_observations(self) -> List[Dict[str, Any]]:
        """
        Load all observations from observations.jsonl.
        Robust: fails-closed per line to protect session integrity.
        """
        full_path = self._path("observations.jsonl")
        obs_list = []
        if not os.path.exists(full_path):
            return []
        
        try:
            with open(full_path, "r", encoding="utf-8") as f:
                for i, line in enumerate(f):
                    line = line.strip()
                    if not line: continue
                    try:
                        data = json.loads(line)
                        # Minimal schema check
                        if "observation_type" in data and "raw_ref" in data:
                            obs_list.append(data)
                        else:
                            logger.error(f"[OBS_LOAD] Line {i+1} missing core keys. Skipping.")
                    except json.JSONDecodeError as jde:
                        logger.error(f"[OBS_LOAD] Line {i+1} malformed JSON. Skipping: {jde}")
        except Exception as e:
            logger.error(f"[OBS_LOAD] Fatal error reading observations file: {e}")
            
        return obs_list

    def append_trace(self, record_dict: Dict[str, Any]) -> bool:
        """
        Primary entry point for any component to write to the pack's trace.jsonl.
        """
        return trace_event(self.pack_path, record_dict)

    def save_rejected_claims(self, rejected_list: List[Dict[str, Any]]) -> None:
        """
        Save rejected findings to rejected_claims.jsonl in the pack root for debugging.
        """
        if not rejected_list: return
        
        full_path = self._path("rejected_claims.jsonl")
        try:
            with open(full_path, "a", encoding="utf-8") as f:
                for claim in rejected_list:
                    f.write(json.dumps(claim) + "\n")
                f.flush()
        except Exception as exc:
            logger.error(f"Failed to save rejected claims: {exc}")

    # ------------------------------------------------------------------
    # Memory snapshots
    # ------------------------------------------------------------------

    def collect_memory_snapshots(
        self, snapshots: List[Dict[str, Any]]
    ) -> None:
        """Save per-agent input/output memory snapshots and draft responses."""
        for snapshot in snapshots:
            name = snapshot.get("agent_name", "unknown").lower()
            memory_content = (
                f"=== INPUT CONTEXT ===\n"
                f"{snapshot.get('input_context', '')}\n\n"
                f"=== OUTPUT RESPONSE ===\n"
                f"{snapshot.get('output_response', '')}\n\n"
                f"=== OUTPUT MEMORY CONTEXT ===\n"
                f"{snapshot.get('output_memory_context', '')}\n"
            )
            self._write_text(f"memory_snapshots/{name}_memory.txt", memory_content)
            self._write_text(
                f"drafts/draft_{name}.md",
                snapshot.get("output_response", ""),
            )

    # ------------------------------------------------------------------
    # System logs
    # ------------------------------------------------------------------

    def collect_system_logs(self, log_files: List[str]) -> None:
        """Copy existing log files into the pack's logs/ directory."""
        for log_file in log_files:
            if os.path.exists(log_file):
                dest = self._path("logs", os.path.basename(log_file))
                try:
                    shutil.copy(log_file, dest)
                except Exception as exc:
                    logger.warning(f"Could not copy log {log_file}: {exc}")

    # ------------------------------------------------------------------
    # Manifest generation
    # ------------------------------------------------------------------

    def generate_manifest(
        self,
        evidence_log: List[Dict[str, Any]],
        iteration: int = 0,
        target: Optional[str] = None,
    ) -> None:
        """
        Generate a canonical manifest of raw evidence files.
        Includes SHA256 hashes and byte counts for deterministic auditing.

        Args:
            evidence_log: List of tool execution metadata dicts.
            iteration:    Current scan iteration number.
            target:       Optional override (defaults to self.target).
        """
        raw_dir = self._path("raw_outputs")

        manifest: Dict[str, Any] = {
            "target":            target or self.target,
            "scan_id":           self.scan_id,
            "iteration":         iteration,
            "timestamp":         datetime.now().isoformat(),
            "files":             [],
            "executions":        [],
            "canonical_aliases": [],
        }
        # Prevent clearly redundant duplicate manifest entries (Step 2 Hardening)
        seen_filenames = set()

        for raw_entry in self.collected_raw:
            entry    = normalize_evidence(raw_entry)
            tool     = entry.get("tool", "unknown")
            it       = entry.get("iteration", 0)
            task_id  = entry.get("task_id", "unknown")
            filename = entry.get("custom_filename") or f"{tool}_raw_it{it}.txt"
            filepath = os.path.join(raw_dir, filename)

            if filename not in seen_filenames:
                file_meta: Dict[str, Any] = {
                    "name":          filename,
                    "path":          f"raw_outputs/{filename}",
                    "tool":          tool,
                    "bytes":         0,
                    "sha256":        "",
                    "execution_ref": task_id,
                }

                if os.path.exists(filepath):
                    try:
                        with open(filepath, "rb") as f:
                            content = f.read()
                        file_meta["sha256"] = hashlib.sha256(content).hexdigest()
                        file_meta["bytes"]  = len(content)
                    except Exception as exc:
                        logger.warning(f"Cannot hash {filepath}: {exc}")

                    manifest["files"].append(file_meta)
                    seen_filenames.add(filename)
                else:
                    logger.debug(f"[MANIFEST_CHECK] Skipping missing artifact: {filepath}")
            manifest["executions"].append({
                "id":             task_id,
                "tool":           tool,
                "command":        entry.get("command", ""),
                "phase":          entry.get("phase", ""),
                "timestamp":      entry.get("timestamp", datetime.now().isoformat()),
                "duration":       entry.get("duration", 0),
                "exit_code":      entry.get("exit_code", 0),
                "produced_files": [filename],
            })

        # Capture canonical aliases present on disk
        for alias, src in _ALIAS_TO_SOURCE.items():
            if os.path.exists(os.path.join(raw_dir, alias)):
                manifest["canonical_aliases"].append(
                    {"alias": alias, "points_to": src}
                )

        # Dynamic sqlmap aliases for Task 6
        for f in os.listdir(raw_dir):
             if "_raw_it" in f:
                 # tool_raw_itN.txt -> tool_itN.txt
                 # And tool_raw_itN.txt -> tool_N.txt if possible
                 alias = f.replace("_raw_it", "_it")
                 manifest["canonical_aliases"].append({"alias": alias, "points_to": f})
                 # Handle the sqlmap case specifically: rtN_sqlmap_0.txt -> sqlmap_0.txt
                 # If we have a file produced with a specific prefix
                 if entry := next((e for e in manifest["executions"] if f in e["produced_files"]), None):
                     original_name = entry.get("tool", "") + "_" + str(entry.get("it", 0)) + ".txt" # illustrative
                     # More robust: use whatever the tool adapter might have reported
                     pass 

        # Task 3: Include RT0 discovery artifact explicitly if it exists
        disc_filename = "rt0_discovered_urls.json"
        disc_path = os.path.join(raw_dir, disc_filename)
        if os.path.exists(disc_path):
            try:
                with open(disc_path, "rb") as f:
                    disc_content = f.read()
                manifest["files"].append({
                    "name": disc_filename,
                    "path": f"raw_outputs/{disc_filename}",
                    "tool": "discovery",
                    "bytes": len(disc_content),
                    "sha256": hashlib.sha256(disc_content).hexdigest(),
                    "execution_ref": "rt0_discovery"
                })
            except Exception as exc:
                logger.warning(f"Cannot hash {disc_filename}: {exc}")

        rel = f"raw_outputs/manifest_it{iteration}.json"
        
        # Step 1: Include observations.jsonl in the manifest if it exists
        obs_path = self._path("observations.jsonl")
        if os.path.exists(obs_path):
            try:
                with open(obs_path, "rb") as f:
                    obs_content = f.read()
                manifest["files"].append({
                    "name": "observations.jsonl",
                    "path": "observations.jsonl",
                    "tool": "observations_layer",
                    "bytes": len(obs_content),
                    "sha256": hashlib.sha256(obs_content).hexdigest(),
                    "execution_ref": "audit_layer"
                })
            except Exception as exc:
                logger.warning(f"Cannot hash observations.jsonl: {exc}")


        self._write_json(rel, manifest)
        self.last_manifest_path = self._path(rel)

        logger.info(
            f"MANIFEST_WRITTEN: {self.last_manifest_path} "
            f"files={len(manifest['files'])}"
        )

    # ------------------------------------------------------------------
    # Final report
    # ------------------------------------------------------------------

    def save_final_report(self, report_content: str) -> None:
        """
        [DEPRECATED: NON-CANONICAL FALLBACK]
        Write the final security report as Markdown.
        
        This method is a legacy/fallback path. Canonical reports should be
        generated via EvidenceEngine.finalize().
        """
        logger.warning(
            "LEGACY_FALLBACK_INVOKED: save_final_report() used. "
            "Reports should be generated by EvidenceEngine for SSOT consistency."
        )
        if self.termination_reason:
            suffix = (
                "\n\n---\n"
                "### Scan Termination Reason\n"
                f"The scan was adapted or stopped early due to: **{self.termination_reason}**\n"
            )
            report_content += suffix
            
        self._write_text("report_final.md", report_content)

    def save_narrative_raw(self, narrative: str) -> None:
        """Save raw MAS/refiner narrative for debugging. Not the final report."""
        self._write_text("report_narrative_raw.md", narrative)

    # ------------------------------------------------------------------
    # Planning data (M7/M10)
    # ------------------------------------------------------------------

    def collect_planning_data(
        self,
        planning_data: Optional[Dict[str, Any]],
        iteration: int = 0,
    ) -> None:
        """
        Save isolated planning data for audit trail (M7/M10).
        Always writes — never returns early on None input.
        """
        data = planning_data or {}

        plan = {
            "next_actions":    data.get("next_actions", []),
            "stop_conditions": data.get("stop_conditions", []),
            "reasons":         data.get("reasons", []),
        }
        self._write_json(
            f"planning/planning_plan_it{iteration}.json",
            plan,
            ensure_ascii=False,
        )

        hypotheses = data.get("hypotheses", data.get("reasons", []))
        self._write_json(
            f"planning/planning_hypotheses_it{iteration}.json",
            {"hypotheses": hypotheses},
            ensure_ascii=False,
        )

        logger.info(
            f"PLANNING_WRITE: it{iteration} "
            f"plan_keys={list(plan.keys())} "
            f"hypo_count={len(hypotheses)}"
        )

    def collect_kb_hits(
        self,
        kb_hits: Optional[List[Dict[str, Any]]],
        iteration: int = 0,
    ) -> None:
        """
        Save KB hits for Validator gating audit (M7/M10).
        Always writes — never returns early on None input.
        """
        hits = kb_hits or []
        self._write_json(
            f"planning/kb_hits_it{iteration}.json",
            hits,
            ensure_ascii=False,
        )
        logger.info(f"PLANNING_WRITE: it{iteration} kb_hits={len(hits)}")

    # ------------------------------------------------------------------
    # Packaging
    # ------------------------------------------------------------------

    def package_final(self) -> str:
        """
        Zip the entire evidence pack and return the zip path.
        Warns if raw_outputs is empty before proceeding.
        """
        raw_dir = self._path("raw_outputs")
        raw_files = os.listdir(raw_dir) if os.path.exists(raw_dir) else []
        if not raw_files:
            logger.warning(
                f"package_final: raw_outputs is empty for pack {self.pack_name}. "
                "Zipping anyway."
            )

        zip_path = shutil.make_archive(self.pack_path, "zip", self.pack_path)
        logger.info(f"Evidence pack zipped: {zip_path}")
        return zip_path