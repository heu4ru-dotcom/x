import logging
import time
import json
import sys
import os
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

class InstallApprovalGate:
    """
    Hardened Interactive Gate for approving dynamic tool installations.
    Enforces fail-closed logic, timeouts, and comprehensive evidence logging.
    v3.1: Adds run-scoped tool-level memory.
    """
    
    def __init__(self, collector, runtime, evidence_log: List[Dict[str, Any]], config):
        """
        Args:
            collector: EvidenceCollector instance for registering artifacts.
            runtime: DockerRuntime instance for execution.
            evidence_log: Reference to the global evidence log list (mutable).
            config: InstallConfig object.
        """
        self.collector = collector
        self.runtime = runtime
        self.evidence_log = evidence_log
        self.config = config
        self.decisions = {} # Cache for approve_all/deny_all
        
        # v3.1 Tool-Level Memory
        self.tool_approve_set = set()
        self.tool_deny_set = set()
        
        # Ensure install audit dir exists
        self.install_dir = os.path.join(self.collector.pack_path, "raw_outputs", "install_requests")
        os.makedirs(self.install_dir, exist_ok=True)

    def ensure_tool(self, tool_binary: str, task_id: str = None) -> bool:
        """
        Ensures a tool is available. If missing, prompts user to install.
        Returns True if tool is available (or successfully installed).
        Returns False if denied or install failed.
        """
        # 1. Check if exists
        # Simulation Check
        if hasattr(self.config, "simulated_missing_tools") and tool_binary in self.config.simulated_missing_tools:
            logger.info(f"[TEST] Simulating missing tool: {tool_binary}")
            return self._handle_missing_tool(tool_binary)

        # 2. Policy Guard: If headless is disabled, skip playwright and katana
        headless_disabled = not getattr(self.config, "enable_headless", True)
        if headless_disabled and tool_binary in ["playwright", "katana"]:
            logger.warning(f"[INSTALL_SKIPPED_BY_POLICY] Tool '{tool_binary}' skipped because headless is disabled in config.")
            return False

        # Store task_id temporarily for prompt
        self.current_task_id = task_id

        if self._check_tool_exists(tool_binary):
            return True

        # 3. If missing, trigger approval flow
        return self._handle_missing_tool(tool_binary)

    def _check_tool_exists(self, tool_binary: str) -> bool:
        """Check if tool exists inside Docker container."""
        # We use 'command -v' to check existence
        cmd = f"command -v {tool_binary}"
        
        # v4.2: Precheck Token
        token = f"PRECHECK:{tool_binary}:{int(time.time())}"
        
        # Use a short timeout for checks
        # v4.2: Pass install_context=True to bypass Production Guard for 'command -v'
        res = self.runtime.run_command(cmd, timeout=10, install_context=True, approval_token=token)
        
        return res["success"] and res["exit_code"] == 0 and res["output"].strip() != ""


    def _handle_missing_tool(self, tool_binary: str) -> bool:
        """Handle approval and installation of a missing tool."""
        timestamp = datetime.now().isoformat()
        
        # Resolution logic
        choice = "2" # Default Deny
        reason = "unknown"
        auto_mode = self.config.approval_mode
        decision_scope = "single"
        tool_mode = "none"
        
        # 1. Check overrides (Precedence High-to-Low)
        if self.config.deny_all:
            choice = "4" # Deny All (Simulated)
            reason = "global_deny_all_flag"
            decision_scope = "global"
        elif self.config.approve_all:
            choice = "3" # Approve All (Simulated)
            reason = "global_approve_all_flag"
            decision_scope = "global"
        elif "all" in self.decisions:
             # Previous "Approve/Deny All" decision
             choice = self.decisions["all"]
             reason = "previous_session_decision"
             decision_scope = "global"
        elif tool_binary in self.tool_deny_set:
             choice = "6" # Deny This Tool (Memory)
             reason = "tool_level_deny_memory"
             decision_scope = "tool"
             tool_mode = "denied"
        elif tool_binary in self.tool_approve_set:
             choice = "5" # Approve This Tool (Memory)
             reason = "tool_level_approve_memory"
             decision_scope = "tool"
             tool_mode = "approved"
        elif auto_mode == "auto-deny":
             choice = "2"
             reason = "config_auto_deny"
        elif auto_mode == "auto-approve":
             choice = "1"
             reason = "config_auto_approve"
        else:
            # 2. Interactive Prompt
             # Only prompt if we are in 'menu' mode and no global overrides
             if not self.config.enabled: 
                 # Safety: if not enabled but tool missing -> Deny
                 choice = "2"
                 reason = "install_gate_disabled"
             else:
                 choice, reason = self._prompt_user(tool_binary, getattr(self, "current_task_id", None))

                 
        # 3. Process Decision
        approved = False
        
        if choice == "1": # Approve
            approved = True
        elif choice == "2": # Deny
            approved = False
        elif choice == "3": # Approve All
            approved = True
            self.decisions["all"] = "3"
            decision_scope = "global"
        elif choice == "4": # Deny All
            approved = False
            self.decisions["all"] = "4"
            decision_scope = "global"
        elif choice == "5": # Approve This Tool (Memory)
            approved = True
            self.tool_approve_set.add(tool_binary)
            decision_scope = "tool"
            tool_mode = "approved"
        elif choice == "6": # Deny This Tool (Memory)
            approved = False
            self.tool_deny_set.add(tool_binary)
            decision_scope = "tool"
            tool_mode = "denied"
        else: # Fallback
            approved = False
            
        # 4. Log Request Artifact
        request_record = {
            "binary": tool_binary,
            "install_method": "apt", # Assumption for Kali
            "timestamp": timestamp,
            "approved": approved,
            "choice": choice,
            "reason": reason,
            "global_mode": str(self.config.approval_mode),
            "decision_scope": decision_scope,
            "tool_mode": tool_mode
        }
        
        self._write_install_artifact(tool_binary, request_record, "request")
        
        if not approved:
            logger.warning(f"Tool install denied: {tool_binary} (Reason: {reason})")
            return False
            
        # 5. Execute Install
        return self._install_tool(tool_binary)

    def _prompt_user(self, tool_binary: str, task_id: str = None) -> tuple:
        """
        Show interactive menu with timeout.
        Returns (choice_char, reason)
        """
        print(f"\n[INSTALL APPROVAL REQUIRED]")
        print(f"Tool: {tool_binary}")
        if task_id:
            print(f"Task: {task_id}")

        print(f"Method: apt-get install (Docker)")
        print(f"Evidence: {self.install_dir}")
        print(f"\nChoose:")
        print(f"  [1] Approve (Install now)")
        print(f"  [2] Deny (Skip tool)")
        print(f"  [3] Approve ALL for this run")
        print(f"  [4] Deny ALL for this run")
        print(f"  [5] Approve THIS TOOL for this run (remember)")
        print(f"  [6] Deny THIS TOOL for this run (remember)")
        print(f"Default: [2] Deny ({self.config.timeout_seconds}s timeout)")
        
        # Check TTY
        if not sys.stdin.isatty():
             print("No TTY detected. Auto-Denying.")
             return "2", "no_tty_default_deny"

        # Platform-specific input with timeout
        start_time = time.time()
        choice = None
        valid_choices = ['1', '2', '3', '4', '5', '6']
        
        try:
            if sys.platform == "win32":
                import msvcrt
                while True:
                    if msvcrt.kbhit():
                        ch = msvcrt.getwch()
                        if ch in valid_choices:
                            choice = ch
                            break
                    if time.time() - start_time > self.config.timeout_seconds:
                        break
                    time.sleep(0.1)
            else:
                import select
                rlist, _, _ = select.select([sys.stdin], [], [], self.config.timeout_seconds)
                if rlist:
                    ch = sys.stdin.read(1)
                    if ch in valid_choices:
                        choice = ch
        except Exception as e:
            logger.error(f"Input error: {e}")
            return "2", "input_error"

        if choice:
            return choice, "operator_selected"
        else:
            print("\nTimeout reached. Auto-Denying.")
            return "2", "timeout_default_deny"

    # Tool-specific install commands (non-apt tools)
    _TOOL_INSTALL_COMMANDS = {
        "playwright": (
            "export DEBIAN_FRONTEND=noninteractive && "
            "apt-get update --fix-missing && "
            "apt-get install -y --fix-missing python3-pip && "
            "python3 -m pip install --break-system-packages playwright && "
            "playwright install chromium --with-deps"
        ),
        "node": (
            "export DEBIAN_FRONTEND=noninteractive && "
            "apt-get update --fix-missing && "
            "apt-get install -y --fix-missing nodejs npm"
        ),
        "katana": (
            "export DEBIAN_FRONTEND=noninteractive && "
            "apt-get update --fix-missing && "
            "apt-get install -y --fix-missing golang git && "
            "go install github.com/projectdiscovery/katana/cmd/katana@latest && "
            "ln -sf /root/go/bin/katana /usr/local/bin/katana"
        ),
    }

    def _install_tool(self, tool_binary: str) -> bool:
        """Run the actual install command inside Docker."""
        logger.info(f"Installing {tool_binary} inside Docker...")
        
        # v6.2: Add retries for apt-get update
        update_cmd = "export DEBIAN_FRONTEND=noninteractive && apt-get update --fix-missing"
        update_success = False
        for i in range(3):
            logger.info(f"Apt update attempt {i+1}/3...")
            # Use a short-ish timeout for updates
            res_upd = self.runtime.run_command(update_cmd, timeout=60, install_context=True)
            if res_upd["success"] and res_upd["exit_code"] == 0:
                update_success = True
                break
            logger.warning(f"Apt update attempt {i+1} failed: {res_upd.get('error') or res_upd.get('stderr')}")
            time.sleep(2)
        
        if not update_success:
            logger.error("Apt update failed after 3 attempts. Proceeding to install with existing cache...")

        # Use tool-specific command if available, otherwise default to apt-get
        if tool_binary in self._TOOL_INSTALL_COMMANDS:
            cmd = self._TOOL_INSTALL_COMMANDS[tool_binary]
            logger.info(f"Using custom install command for {tool_binary}")
        else:
            cmd = f"export DEBIAN_FRONTEND=noninteractive && apt-get install -y --fix-missing {tool_binary}"
        
        # v4.2: Install Token
        token = f"INSTALL:{tool_binary}:{int(time.time())}"
        
        res = self.runtime.run_command(cmd, timeout=300, install_context=True, approval_token=token)


        
        # Log execution
        self._log_execution_evidence(tool_binary, "install", res)
        
        if res["success"] and res["exit_code"] == 0:
            logger.info(f"Successfully installed {tool_binary}")
            
            # v4.0 Enterprise Kali Versioning Hook
            if hasattr(self.config, "versioning_enabled") and self.config.versioning_enabled:
                try:
                    new_tag = self.runtime.commit_session(
                        reason=f"Install {tool_binary}",
                        installed_tools=[tool_binary]
                    )
                    logger.info(f"Kali Version Auto-Committed: {new_tag}")
                    
                    # Log Commit Artifact
                    self._write_install_artifact(
                        tool_binary, 
                        {"new_version": new_tag, "tools": [tool_binary]}, 
                        "commit"
                    )
                except Exception as e:
                    logger.error(f"Failed to commit new Kali version: {e}")
                    # We do NOT fail the install if commit fails, unless strictly required?
                    # Directive says "If docker commit fails: -> Abort scan, Exit code 6"
                    # So we MUST raise.
                    raise RuntimeError(f"IMAGE_COMMIT_FAILURE: {e}")

            return True
        else:
            logger.error(f"Failed to install {tool_binary}: {res['error'] or res['stderr']}")
            return False

    def _write_install_artifact(self, tool_binary: str, data: Dict, suffix: str):
        """Write JSON artifact and add to evidence log for manifest."""
        filename = f"{tool_binary}_{suffix}_{int(time.time())}.json"
        path = os.path.join(self.install_dir, filename)
        
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4)
            
        # Register in evidence log so it appears in manifest
        # We simulate a "tool execution" to get it into the manifest via EvidenceCollector logic
        # OR we just rely on the file existing if we had a "scan dir" mode, but we don't.
        # We must add an entry to evidence_log.
        
        entry = {
            "tool": f"install_gate_{suffix}",
            "iteration": 0, # Meta-level
            "stdout": json.dumps(data, indent=4), # Virtual stdout
            "stderr": "",
            "command": "internal_gate_decision",
            "custom_filename": f"install_requests/{filename}",
            "phase": "installation",
            "task_id": f"install_{tool_binary}"
        }
        self.evidence_log.append(entry)

    def _log_execution_evidence(self, tool_binary: str, phase: str, result: Dict):
        """Log the raw output of the install command."""
        entry = {
            "tool": f"apt_{tool_binary}",
            "iteration": 0,
            "stdout": result["output"],
            "stderr": result.get("metadata", {}).get("stderr", ""),
            "command": result.get("metadata", {}).get("command", "unknown"),
            "custom_filename": f"install_requests/{tool_binary}_{phase}.log",
            "phase": "installation",
            "task_id": f"install_{tool_binary}_{phase}"
        }
        self.evidence_log.append(entry)

    def get_memory_summary(self):
        """Return summary of tool-level memory."""
        return {
            "tool_approved": list(self.tool_approve_set),
            "tool_denied": list(self.tool_deny_set)
        }

