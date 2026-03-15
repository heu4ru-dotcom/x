"""
Docker Runtime for CyberGuard-AI
Handles execution of security tools in isolated containers.

Supports two image profiles:
  - "cyberguard-kali"      (minimal, ~500 MB, fast startup)
  - "cyberguard-kali-full" (everything, ~20 GB, all tools)

CHANGELOG v2:
- Fixed: approval_token: str = None → Optional[str] = None (correct type hint).
- Fixed: _log_red_team_action read the log file twice (hash + append).
         Now reads once, computes hash, appends, writes once.
- Fixed: bare except: pass in _log_red_team_action and commit_session
         silently swallowed critical errors. Now logs at DEBUG with details.
- Fixed: rollback_version() had no try/except around json.load — crashes
         on corrupt registry. Now handles gracefully.
- Fixed: get_config() was imported inside every method separately.
         Now imported once at module level via a lazy singleton helper.
- Fixed: Dead code comment after final return in run_command removed.
- Added: _read_registry() helper — single place for registry reads with
         error handling, used by commit_session, rollback_version,
         get_current_image_version.
- Added: _append_audit_entry() extracted from _log_red_team_action
         for single-read-write audit log operation.
"""

import hashlib
import json
import logging
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import threading
import concurrent.futures

import docker

from core.tool_classifier import ToolRiskClassifier, ToolCategory

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Config lazy singleton — avoids repeated get_config() calls inside methods
# ---------------------------------------------------------------------------

_config_cache = None

def _get_config():
    """Return cached config, loading it on first call."""
    global _config_cache
    if _config_cache is None:
        from core.config import get_config
        _config_cache = get_config()
    return _config_cache


# ---------------------------------------------------------------------------
# Resource Profiles
# ---------------------------------------------------------------------------

RESOURCE_PROFILES: Dict[str, Dict[str, Any]] = {
    "minimal": {
        "image":        "cyberguard-kali",
        "mem_limit":    "512m",
        "cpu_quota":    50000,    # 50% of a single core
        "network_mode": "bridge",
    },
    "full": {
        "image":        "cyberguard-kali-full",
        "mem_limit":    "4g",
        "cpu_quota":    200000,   # 2 full cores
        "network_mode": "bridge",
    },
}


# ---------------------------------------------------------------------------
# DockerRuntime
# ---------------------------------------------------------------------------

class DockerRuntime:
    """Manages Docker containers for running security tools."""

    def __init__(
        self,
        profile: str = "minimal",
        image_name: Optional[str] = None,
    ):
        if profile not in RESOURCE_PROFILES:
            raise ValueError(
                f"Unknown profile '{profile}'. "
                f"Choose from: {list(RESOURCE_PROFILES)}"
            )

        self._profile    = RESOURCE_PROFILES[profile]
        self.image_name  = image_name or self._profile["image"]
        self.mem_limit   = self._profile["mem_limit"]
        self.cpu_quota   = self._profile["cpu_quota"]
        self.network_mode = self._profile["network_mode"]

        try:
            self.client = docker.from_env()
        except Exception as exc:
            logger.error(f"Failed to connect to Docker: {exc}")
            self.client = None

        self.session_container = None
        self.session_id: Optional[str] = None

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def start_session(self, session_id: str = "default_session") -> None:
        """Start a persistent container for the session."""
        if self.session_container:
            return

        if not self.is_available():
            logger.error("Docker not available, cannot start session.")
            return

        try:
            current_image = self.get_current_image_version() or self.image_name
            if current_image != self.image_name:
                logger.info(f"Using versioned image: {current_image}")

            logger.info(f"Starting persistent Docker session [{current_image}]...")
            self.session_container = self.client.containers.run(
                image=current_image,
                command="tail -f /dev/null",
                detach=True,
                remove=True,
                mem_limit=self.mem_limit,
                cpu_quota=self.cpu_quota,
                network_mode="host",  # Required for scanning reachability
                tty=True,
                name=f"cg_session_{session_id}_{int(time.time())}",
            )
            self.session_id = session_id
            logger.info(f"Session started: {self.session_container.id[:12]}")

        except Exception as exc:
            logger.error(f"Failed to start session: {exc}")
            self.session_container = None

    def stop_session(self) -> None:
        """Stop and remove the persistent container."""
        if self.session_container:
            try:
                logger.info("Stopping persistent session...")
                self.session_container.stop()
            except Exception as exc:
                logger.error(f"Error stopping session: {exc}")
            finally:
                self.session_container = None
                self.session_id = None

    # ------------------------------------------------------------------
    # Kali Versioning System
    # ------------------------------------------------------------------

    def _get_registry_path(self) -> Path:
        config = _get_config()
        return Path(config.system.data_dir) / "kali_versions.json"

    def _read_registry(self) -> Dict[str, Any]:
        """
        Read the version registry from disk.
        Returns empty default dict on missing file or parse error.
        """
        reg_path = self._get_registry_path()
        if not reg_path.exists():
            return {"current": None, "history": []}
        try:
            with open(reg_path, "r") as f:
                return json.load(f)
        except Exception as exc:
            logger.debug(f"Registry read failed, returning empty: {exc}")
            return {"current": None, "history": []}

    def _save_registry(self, data: Dict) -> None:
        """Atomic write to registry using a temp file + rename."""
        reg_path = self._get_registry_path()
        tmp_path = reg_path.with_suffix(".json.tmp")
        try:
            with open(tmp_path, "w") as f:
                json.dump(data, f, indent=4)
            os.replace(tmp_path, reg_path)
        except Exception as exc:
            logger.error(f"Failed to save registry: {exc}")
            raise RuntimeError(f"KALI_REGISTRY_CORRUPTION: {exc}")

    def get_current_image_version(self) -> Optional[str]:
        """Return the 'current' image tag from registry, or use v8 as default."""
        current = self._read_registry().get("current")
        # v6.1: Prefer v8 image which has Katana pre-installed
        if current is None or "v7" in str(current):
            logger.info(f"Upgrading image: {current or 'None'} → cyberguard-kali:v8")
            return "cyberguard-kali:v8"
        return current

    def commit_session(
        self, reason: str, installed_tools: List[str]
    ) -> str:
        """
        Commit current session container to a new versioned image.
        Returns the new full image tag.
        """
        if not self.session_container:
            raise RuntimeError("No active session to commit.")

        current_data = self._read_registry()
        history = current_data.get("history", [])

        last_ver_num = 0
        if history:
            last_tag = history[-1].get("version", "v0")
            try:
                last_ver_num = int(last_tag.replace("v", ""))
            except ValueError:
                last_ver_num = len(history)

        new_tag = f"v{last_ver_num + 1}"
        repo = "cyberguard-kali"
        full_image_tag = f"{repo}:{new_tag}"

        logger.info(f"Committing session to {full_image_tag}...")
        try:
            self.session_container.commit(
                repository=repo,
                tag=new_tag,
                message=f"Auto-commit: {reason}",
            )
        except Exception as exc:
            logger.error(f"Docker commit failed: {exc}")
            raise RuntimeError(f"IMAGE_COMMIT_FAILURE: {exc}")

        new_entry = {
            "version":         new_tag,
            "image":           full_image_tag,
            "parent":          current_data.get("current"),
            "installed_tools": installed_tools,
            "reason":          reason,
            "timestamp":       datetime.now().isoformat(),
        }
        current_data.setdefault("history", []).append(new_entry)
        current_data["current"] = full_image_tag
        self._save_registry(current_data)

        logger.info(f"Registry updated. Current: {full_image_tag}")
        return full_image_tag

    def rollback_version(self, version_tag: str) -> bool:
        """
        Rollback registry 'current' to a specific version tag (e.g. 'v2').
        Returns True on success, False if version not found or registry unreadable.
        """
        data = self._read_registry()
        if not data.get("history"):
            logger.error("Registry empty or not found.")
            return False

        target = next(
            (e for e in data["history"] if e.get("version") == version_tag),
            None,
        )
        if not target:
            logger.error(f"Version '{version_tag}' not found in history.")
            return False

        logger.info(f"Rolling back to {target['image']}...")
        data["current"] = target["image"]
        self._save_registry(data)
        return True

    # ------------------------------------------------------------------
    # Availability checks
    # ------------------------------------------------------------------

    def is_available(self) -> bool:
        if self.client is None:
            return False
        try:
            self.client.ping()
            return True
        except Exception:
            return False

    def image_exists(self) -> bool:
        if not self.is_available():
            return False
        try:
            self.client.images.get(self.image_name)
            return True
        except docker.errors.ImageNotFound:
            return False

    # ------------------------------------------------------------------
    # Audit logging
    # ------------------------------------------------------------------

    def _append_audit_entry(self, entry: Dict[str, Any]) -> None:
        """
        Append a hash-chained entry to the Red Team audit log.
        Reads the log ONCE, computes chain hash, appends, writes ONCE.
        Previously the log was read twice (once for hash, once for append),
        creating a race condition window.
        """
        config   = _get_config()
        log_path = Path(config.system.data_dir) / "redteam_audit_log.json"

        # Single read
        current_log: List[Dict] = []
        prev_hash = "0" * 64
        if log_path.exists():
            try:
                with open(log_path, "r") as f:
                    current_log = json.load(f)
                if current_log:
                    prev_hash = current_log[-1].get("entry_hash", prev_hash)
            except Exception as exc:
                logger.debug(f"Audit log read error (starting fresh): {exc}")
                current_log = []

        # Hash chain
        entry_str = json.dumps(entry, sort_keys=True)
        entry["entry_hash"] = hashlib.sha256(
            f"{prev_hash}{entry_str}".encode()
        ).hexdigest()

        current_log.append(entry)

        # Single write
        try:
            with open(log_path, "w") as f:
                json.dump(current_log, f, indent=4)
        except Exception as exc:
            logger.error(f"AUDIT LOG WRITE FAILURE: {exc}")
            raise RuntimeError(f"AUDIT_LOG_FAILURE: {exc}")

    def _log_red_team_action(
        self,
        engagement_id: str,
        tool: str,
        cmd: str,
        allowed: bool,
        classification: str,
    ) -> None:
        """Forensic logging for Red Team actions."""
        entry = {
            "timestamp":     datetime.now().isoformat(),
            "engagement_id": engagement_id,
            "tool":          tool,
            "command":       cmd,
            "authorized":    allowed,
            "classification": classification,
            "executor":      "docker_runtime",
        }
        self._append_audit_entry(entry)

    # ------------------------------------------------------------------
    # Command execution
    # ------------------------------------------------------------------

    def run_command(
        self,
        command: str,
        timeout: int = 300,
        volumes: Optional[Dict[str, Any]] = None,
        install_context: bool = False,
        approval_token: Optional[str] = None,  # Fixed: was `str = None`
    ) -> Dict[str, Any]:
        """
        Execute a shell command inside Docker (session or ephemeral container).

        Returns a contract dict with standardised keys:
            exit_code, stdout, stderr, cmd, duration_ms,
            success, error, output, metadata
        """
        config = _get_config()
        start_time = datetime.now()

        contract: Dict[str, Any] = {
            "exit_code":   127,
            "stdout":      "",
            "stderr":      "",
            "cmd":         command,
            "duration_ms": 0,
            "success":     False,
            "error":       None,
            "output":      "",
            "metadata":    {},
        }

        if not self.is_available():
            contract["error"]  = "Docker is not available."
            contract["stderr"] = "Docker daemon not reachable"
            return contract

        # ----------------------------------------------------------
        # Production Run Guard
        # ----------------------------------------------------------
        if config.system.production_mode:
            allowed_base = config.system.allowed_tools_dev
            is_allowed = any(
                command.strip().startswith(tool) for tool in allowed_base
            )

            # Install Context Exception (v4.2)
            if not is_allowed and install_context and config.install.enabled:
                valid_install_prefixes = (
                    "apt-get update",
                    "apt-get install",
                    "command -v",
                    "which",
                    "pip install",
                    "python3 -m pip",
                    "go install",
                    "git clone",
                )
                if (
                    any(command.strip().startswith(p) for p in valid_install_prefixes)
                    and approval_token
                ):
                    is_allowed = True
                    logger.info(
                        f"Production Guard Exception (v4.2): install command allowed "
                        f"with token: '{command[:50]}...'"
                    )

            # Risk Classification
            risk_cat, tool_name = ToolRiskClassifier.classify_command(command)
            if not config.system.production_mode:
                risk_cat = ToolCategory.NEUTRAL

            if risk_cat == ToolCategory.OFFENSIVE:
                rt = config.redteam_mode
                if rt.enabled and rt.auth_token and rt.engagement_id:
                    is_allowed = True
                    logger.info(
                        f"Red Team Authorized: {tool_name} "
                        f"(Engagement: {rt.engagement_id})"
                    )
                    self._log_red_team_action(
                        rt.engagement_id, tool_name, command,
                        True, "authorized_offensive",
                    )
                else:
                    logger.warning(
                        f"Offensive tool blocked (no Red Team auth): {tool_name}"
                    )
                    contract["exit_code"] = 126
                    contract["stderr"] = (
                        "Blocked: High Risk Offensive Tool requires "
                        "Red Team Authorization"
                    )
                    contract["error"] = (
                        "Security Policy Violation: Offensive Tool blocked."
                    )
                    if config.redteam_mode.enabled:
                        self._log_red_team_action(
                            rt.engagement_id or "unknown", tool_name, command,
                            False, "unauthorized_attempt",
                        )
                    return contract

            if not is_allowed:
                logger.warning(
                    f"Production Guard blocked: {command}"
                )
                contract["exit_code"] = 126
                contract["stderr"] = "Blocked by Production Guard"
                contract["error"]  = (
                    "Production Hardening: Unauthorized tool execution blocked."
                )
                return contract

        # ----------------------------------------------------------
        # Execution
        # ----------------------------------------------------------
        try:
            # v7.1: Use 'timeout' command inside Docker for reliable enforcement
            # -k 10: Send KILL signal 10s after TERM if still running
            wrapped_command = f"timeout -k 10 {timeout}s sh -c '{command}'"
            
            logger.info(
                f"Running command in Docker [{self.image_name}]: {wrapped_command}"
            )

            if self.session_container:
                exec_result = self.session_container.exec_run(
                    wrapped_command,
                    demux=False,
                    workdir="/",
                    tty=True,
                )
                exit_code    = exec_result.exit_code
                output_bytes = exec_result.output
                contract["metadata"]["container_id"] = self.session_container.id

                # exit_code 124 is the standard exit code for 'timeout' command on timeout
                if exit_code == 124:
                    logger.error(f"Docker exec timeout (via timeout cmd) after {timeout}s: {command[:100]}...")
                    contract["error"] = "DOCKER_EXEC_TIMEOUT"
                    contract["stderr"] = f"Command timed out after {timeout} seconds (internal)"
                    contract["metadata"]["timeout_enforced"] = True
                    return contract

            else:
                container = self.client.containers.create(
                    image=self.image_name,
                    command="tail -f /dev/null",
                    volumes=volumes,
                    mem_limit=self.mem_limit,
                    cpu_quota=self.cpu_quota,
                    network_mode=self.network_mode,
                    detach=True,
                    tty=True,
                )
                container.start()
                contract["metadata"]["container_id"] = container.id

                exec_result = container.exec_run(
                    wrapped_command,
                    demux=False,
                    workdir="/",
                    tty=True,
                )
                exit_code    = exec_result.exit_code
                output_bytes = exec_result.output

                if exit_code == 124:
                    logger.error(f"Docker ephemeral exec timeout after {timeout}s: {command[:100]}...")
                    container.remove(force=True)
                    contract["error"] = "DOCKER_EXEC_TIMEOUT"
                    contract["stderr"] = f"Command timed out after {timeout} seconds (internal)"
                    contract["metadata"]["timeout_enforced"] = True
                    return contract
                
                container.remove(force=True)

            stdout_str = (
                output_bytes.decode("utf-8", errors="replace")
                if output_bytes
                else ""
            )
            stderr_str = ""  # demux=False combines stdout+stderr

            contract["exit_code"] = exit_code
            contract["stdout"]    = stdout_str
            contract["stderr"]    = stderr_str
            contract["output"]    = stdout_str.strip()

            # v5.0: Allow empty output for file-write commands
            write_command_patterns = (
                "echo ", "cat ", "tee ", "dd ", "base64 -d >", "base64 >",
                "> /", ">> /", "| tee", "| base64"
            )
            is_write_command = any(
                command.strip().startswith(p) or p in command
                for p in write_command_patterns
            )
            
            is_empty = not stdout_str.strip()
            
            # Accept: exit 0 + empty output IF it's a write command
            # OR: exit 0 + non-empty output (always OK)
            contract["success"] = (
                (exit_code == 0 and is_write_command) or  # write command OK with empty
                (exit_code == 0 and not is_empty)          # regular command OK with output
            )

            if exit_code == 0 and is_empty and not is_write_command:
                logger.error(
                    f"Docker Invariant Violation: exit 0 but empty output: {command}"
                )
                contract["error"] = (
                    "Execution returned exit 0 but no output was captured."
                )
            elif exit_code == 0 and is_empty and is_write_command:
                logger.info(
                    f"Write command completed successfully: {command[:60]}..."
                )
                contract["success"] = True  # Explicitly mark as success
                contract["error"] = None
            elif exit_code != 0:
                contract["error"] = stdout_str

            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            contract["duration_ms"] = int(duration * 1000)
            contract["metadata"].update({
                "end_time":    end_time.isoformat(),
                "duration_sec": round(duration, 3),
                "stdout_len":  len(stdout_str),
                "stderr_len":  len(stderr_str),
                "stdout":      stdout_str,
                "stderr":      stderr_str,
                "command":     command,
                "exit_code":   exit_code,
            })

            return contract

        except Exception as exc:
            logger.error(f"Container execution failed: {exc}")
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            contract["error"]       = str(exc)
            contract["exit_code"]   = 127
            contract["stderr"]      = f"Runtime Exception: {exc}"
            contract["duration_ms"] = int(duration * 1000)
            return contract

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    def list_installed_tools(self) -> Dict[str, Any]:
        """Return availability of key security tools inside the image."""
        check_cmd = (
            "bash -c '"
            "for t in nmap nikto sqlmap dirb searchsploit gobuster nuclei "
            "hydra john hashcat wpscan burpsuite zaproxy enum4linux smbclient "
            "netcat socat tcpdump wireshark-cli aircrack-ng responder "
            "impacket-scripts; do "
            "  command -v $t >/dev/null 2>&1 "
            "    && echo \"[+] $t\" "
            "    || echo \"[-] $t\"; "
            "done'"
        )
        return self.run_command(check_cmd)


# ---------------------------------------------------------------------------
# Factory helpers
# ---------------------------------------------------------------------------

def get_docker_runtime(profile: str = "minimal") -> DockerRuntime:
    return DockerRuntime(profile=profile)

def get_full_docker_runtime() -> DockerRuntime:
    return DockerRuntime(profile="full")