"""
redteam/tool_adapter_bridge.py
Consistent bridge between existing SecurityTool (core/tools.py) and
the Red Team AttackResult model.

Plugins do NOT import SecurityTool directly. They access tools through
PluginExecutionContext.tool_runner, which is a ToolAdapterBridge instance.

This provides:
  - Execution normalization
  - Stdout/stderr capture
  - Timing
  - Error handling
  - Budget awareness (via existing SecurityTool)
  - Consistent AttackResult conversion
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, Optional

from redteam.models import AttackResult, ExecutionOutcome

logger = logging.getLogger(__name__)


class ToolAdapterBridge:
    """Wraps core/tools.py SecurityTool.run() → AttackResult.

    Usage (inside a plugin's run() method):
        result = context.tool_runner.run_tool(
            "curl", "curl -I -s http://target.com", timeout=30
        )
        # result is an AttackResult with normalized fields
    """

    def __init__(self, runtime=None, budget=None):
        self._runtime = runtime
        self._budget = budget

    def run_tool(
        self,
        tool_name: str,
        command: str,
        timeout: int = 120,
    ) -> AttackResult:
        """Execute a security tool and return a normalized AttackResult.

        Args:
            tool_name: Registered tool name (curl, nmap, sqlmap, etc.)
            command: Full command string to execute
            timeout: Max execution time in seconds

        Returns:
            AttackResult with outcome, raw_output, duration, and error info
        """
        t0 = time.time()

        try:
            # Late import to avoid circular dependency
            from core.tools import get_tool

            tool = get_tool(
                tool_name,
                runtime=self._runtime,
                budget=self._budget,
                timeout=timeout,
            )
            raw_result = tool.run(command, tool_name)
            duration = time.time() - t0

            return self._to_attack_result(
                tool_name, command, raw_result, duration
            )

        except ValueError as e:
            # Unknown tool name
            duration = time.time() - t0
            logger.error(f"[ToolAdapterBridge] Unknown tool '{tool_name}': {e}")
            return AttackResult(
                outcome=ExecutionOutcome.TOOL_FAILURE,
                plugin_name=tool_name,
                target=command,
                error_message=str(e),
                duration_sec=round(duration, 3),
            )
        except Exception as e:
            duration = time.time() - t0
            logger.error(f"[ToolAdapterBridge] Tool '{tool_name}' failed: {e}")
            return AttackResult(
                outcome=ExecutionOutcome.ERROR,
                plugin_name=tool_name,
                target=command,
                error_message=str(e),
                duration_sec=round(duration, 3),
            )

    def _to_attack_result(
        self,
        tool_name: str,
        command: str,
        raw_result: Dict[str, Any],
        duration: float,
    ) -> AttackResult:
        """Convert SecurityTool raw dict to AttackResult."""
        meta = raw_result.get("metadata", {})
        stdout = meta.get("stdout", raw_result.get("output", ""))
        stderr = meta.get("stderr", "")
        outcome = self._classify_outcome(meta)

        return AttackResult(
            outcome=outcome,
            plugin_name=tool_name,
            target=command,
            findings=[],           # Plugin is responsible for parsing findings
            raw_output=stdout,
            evidence_files=[],
            duration_sec=round(duration, 3),
            error_message=stderr if outcome != ExecutionOutcome.SUCCESS else "",
            metadata={
                "exit_code": meta.get("exit_code", -1),
                "timed_out": meta.get("timed_out", False),
                "stdout_len": meta.get("stdout_len", len(stdout)),
                "stderr_len": meta.get("stderr_len", len(stderr)),
                "original_command": command,
            },
        )

    @staticmethod
    def _classify_outcome(meta: Dict[str, Any]) -> ExecutionOutcome:
        """Map tool execution metadata to deterministic ExecutionOutcome."""
        if meta.get("timed_out"):
            return ExecutionOutcome.TIMEOUT
        if meta.get("budget_exhausted"):
            return ExecutionOutcome.BLOCKED_BY_SAFETY
        if meta.get("denied_by_policy"):
            return ExecutionOutcome.BLOCKED_BY_SAFETY

        exit_code = meta.get("exit_code", -1)
        if exit_code == 0:
            return ExecutionOutcome.SUCCESS
        if exit_code in (1, 2):
            # Many tools return 1/2 for "ran but found nothing" or "ran with warnings"
            stdout_len = meta.get("stdout_len", 0)
            if stdout_len > 0:
                return ExecutionOutcome.PARTIAL
            return ExecutionOutcome.NO_SIGNAL

        return ExecutionOutcome.TOOL_FAILURE
