"""
Sandbox Executor for CyberGuard-AI.

Provides a secure, isolated environment for running Proof-of-Concept (PoC)
exploit scripts. Code is executed inside Docker containers with:
  - No network access (network_mode: none)
  - Read-only filesystem (read_only: True)
  - Memory limit (256 MB)
  - CPU limit (1 core)
  - Timeout enforcement (30s default)
  - Output capture and evidence collection

This is the execution backend for the Autonomous Solver Agent.
"""

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Execution Result
# ---------------------------------------------------------------------------

@dataclass
class SandboxResult:
    """Result of a sandboxed code execution."""
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    code_hash: str          # SHA-256 of the executed code
    evidence_file: str      # Path to saved evidence
    exploit_confirmed: bool # Whether output indicates exploitation
    observations: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Sandbox Executor
# ---------------------------------------------------------------------------

class SandboxExecutor:
    """
    Execute Python scripts in an isolated Docker sandbox.
    
    Security constraints:
        - No network access
        - Read-only root filesystem
        - 256 MB memory limit
        - 1 CPU core
        - 30s timeout
        - tmpfs for /tmp only
    """

    def __init__(self, docker_runtime=None, timeout: int = 30):
        self.docker_runtime = docker_runtime
        self.timeout = timeout
        self._execution_count = 0

    def execute(
        self,
        code: str,
        pack_dir: str,
        target: str = "",
        description: str = "",
    ) -> SandboxResult:
        """
        Execute Python code in the sandbox and collect results.
        
        Args:
            code: Python source code to execute.
            pack_dir: Evidence pack directory to save results.
            target: Target being tested (for logging/evidence).
            description: Human-readable description of what the code does.
        
        Returns:
            SandboxResult with stdout, stderr, and evidence.
        """
        self._execution_count += 1
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()

        # Safety checks on the code
        safety_ok, safety_reason = self._safety_check(code)
        if not safety_ok:
            logger.warning(f"[SANDBOX] Code rejected: {safety_reason}")
            return SandboxResult(
                success=False, exit_code=126,
                stdout="", stderr=f"SAFETY_REJECTED: {safety_reason}",
                duration_ms=0, code_hash=code_hash,
                evidence_file="", exploit_confirmed=False,
            )

        # Save code to evidence pack
        raw_dir = Path(pack_dir) / "raw_outputs"
        raw_dir.mkdir(parents=True, exist_ok=True)
        poc_filename = f"poc_{self._execution_count}.py"
        poc_path = raw_dir / poc_filename
        poc_path.write_text(code, encoding="utf-8")

        # Execute in Docker sandbox
        start_time = time.time()
        exec_result = self._run_in_sandbox(code)
        duration_ms = int((time.time() - start_time) * 1000)

        # Save output as evidence
        output_filename = f"poc_{self._execution_count}_output.txt"
        output_path = raw_dir / output_filename
        output_content = (
            f"=== PoC Execution Result ===\n"
            f"Target: {target}\n"
            f"Description: {description}\n"
            f"Code Hash: {code_hash}\n"
            f"Exit Code: {exec_result['exit_code']}\n"
            f"Duration: {duration_ms}ms\n"
            f"\n=== STDOUT ===\n"
            f"{exec_result['stdout']}\n"
            f"\n=== STDERR ===\n"
            f"{exec_result['stderr']}\n"
        )
        output_path.write_text(output_content, encoding="utf-8")

        # Check for exploitation indicators
        exploit_confirmed = self._check_exploitation(exec_result["stdout"], exec_result["stderr"])

        # Build observations from the result
        observations = self._extract_observations(
            exec_result, poc_filename, output_filename, target,
        )

        result = SandboxResult(
            success=exec_result["exit_code"] == 0,
            exit_code=exec_result["exit_code"],
            stdout=exec_result["stdout"],
            stderr=exec_result["stderr"],
            duration_ms=duration_ms,
            code_hash=code_hash,
            evidence_file=f"raw_outputs/{output_filename}",
            exploit_confirmed=exploit_confirmed,
            observations=observations,
        )

        logger.info(
            f"[SANDBOX] Execution #{self._execution_count}: "
            f"exit={result.exit_code}, confirmed={result.exploit_confirmed}, "
            f"duration={duration_ms}ms"
        )
        return result

    def _safety_check(self, code: str) -> tuple:
        """
        Static analysis safety check on PoC code.
        Blocks dangerous patterns that could escape the sandbox.
        """
        dangerous_patterns = [
            ("import subprocess", "subprocess module is not allowed"),
            ("os.system(", "os.system calls are not allowed"),
            ("os.exec", "os.exec calls are not allowed"),
            ("__import__('os')", "dynamic os import not allowed"),
            ("eval(", "eval() is not allowed"),
            ("exec(", "exec() as a function is not allowed in PoC code"),
            ("shutil.rmtree", "file deletion not allowed"),
            ("open('/etc/", "accessing system files not allowed"),
            ("import ctypes", "ctypes not allowed"),
            ("import multiprocessing", "multiprocessing not allowed"),
        ]
        for pattern, reason in dangerous_patterns:
            if pattern in code:
                return False, reason
        
        # Max code length
        if len(code) > 10000:
            return False, "Code exceeds 10,000 character limit"

        return True, "OK"

    def _run_in_sandbox(self, code: str) -> Dict[str, Any]:
        """
        Execute code using DockerRuntime or fallback to local execution.
        """
        if self.docker_runtime:
            try:
                # Write code as a temp script and execute in container
                escaped = code.replace("'", "'\\''")
                cmd = f"python3 -c '{escaped}'"
                result = self.docker_runtime.run_command(
                    command=cmd,
                    timeout=self.timeout,
                )
                return {
                    "exit_code": result.get("exit_code", 1),
                    "stdout": result.get("stdout", ""),
                    "stderr": result.get("stderr", ""),
                }
            except Exception as e:
                logger.error(f"[SANDBOX] Docker execution failed: {e}")
                return {"exit_code": 1, "stdout": "", "stderr": str(e)}
        else:
            # Fallback: local execution with timeout (for testing)
            return self._local_execute(code)

    def _local_execute(self, code: str) -> Dict[str, Any]:
        """
        Local execution fallback (for testing without Docker).
        Uses restricted builtins and timeout.
        """
        import io
        import sys
        from contextlib import redirect_stdout, redirect_stderr

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        try:
            # Restricted globals — no file I/O, no imports beyond safe ones
            safe_globals = {
                "__builtins__": {
                    "print": print, "range": range, "len": len,
                    "str": str, "int": int, "float": float, "bool": bool,
                    "list": list, "dict": dict, "tuple": tuple, "set": set,
                    "True": True, "False": False, "None": None,
                    "isinstance": isinstance, "type": type,
                    "enumerate": enumerate, "zip": zip, "map": map,
                    "min": min, "max": max, "sum": sum, "abs": abs,
                    "sorted": sorted, "reversed": reversed,
                    "Exception": Exception, "ValueError": ValueError,
                    "TypeError": TypeError, "KeyError": KeyError,
                },
            }
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                exec(code, safe_globals)
            return {
                "exit_code": 0,
                "stdout": stdout_buf.getvalue(),
                "stderr": stderr_buf.getvalue(),
            }
        except Exception as e:
            return {
                "exit_code": 1,
                "stdout": stdout_buf.getvalue(),
                "stderr": f"{type(e).__name__}: {e}",
            }

    def _check_exploitation(self, stdout: str, stderr: str) -> bool:
        """Check output for exploitation success indicators."""
        indicators = [
            "EXPLOIT_SUCCESS",
            "VULNERABILITY_CONFIRMED",
            "POC_VERIFIED",
            "SQL injection confirmed",
            "Command injection confirmed",
            "XSS confirmed",
            "Authentication bypassed",
            "Access granted",
            "Sensitive data exposed",
        ]
        combined = (stdout + stderr).lower()
        return any(ind.lower() in combined for ind in indicators)

    def _extract_observations(
        self,
        result: Dict[str, Any],
        poc_file: str,
        output_file: str,
        target: str,
    ) -> List[Dict[str, Any]]:
        """Extract structured observations from PoC output."""
        from core.observations import ObservationType, create_observation

        observations = []

        # If PoC succeeded, create an observation
        if result["exit_code"] == 0 and result["stdout"].strip():
            obs = create_observation(
                obs_type=ObservationType.VULNERABLE_PARAMETER,
                subject=f"poc_result",
                key="poc_output",
                value=result["stdout"][:500],
                file_path=f"raw_outputs/{output_file}",
                line_start=1,
                line_end=10,
                target_host=target,
            )
            if obs:
                observations.append(obs)

        return observations

    @property
    def stats(self) -> Dict[str, int]:
        return {"total_executions": self._execution_count}
