"""
ToolRunner — Isolated external tool executor for CyberGuard-AI ScanEngine.

Wraps Docker command execution with:
  - Async support (asyncio-native)
  - Parallel task execution via asyncio.gather (when safe)
  - Runtime anomaly detection (fast exits, error keywords)
  - Structured evidence record construction
  - Safe-point polling for operator PAUSE/STOP

Does NOT know about agents, MAS, or the report pipeline — it only
runs commands and returns structured evidence dicts.
"""

import asyncio
import json
import logging
import os
import time
from typing import Any, Callable, Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from core.execution_context import ExecutionContext
    from core.scan_telemetry import ScanTelemetry

logger = logging.getLogger(__name__)

# -------------------------------------------------------------------------
# Anomaly detection thresholds
# -------------------------------------------------------------------------

_FAST_EXIT_THRESHOLD = 0.3      # seconds — strong anomaly
_WARN_EXIT_THRESHOLD = 1.0      # seconds — warning if paired with error keywords
_ERROR_KEYWORDS = [
    "error", "connection refused", "timed out", "403",
    "invalid", "no parameter", "unreachable",
]


# -------------------------------------------------------------------------
# Evidence record builder
# -------------------------------------------------------------------------

def _build_evidence_record(
    tool: str,
    command: str,
    stdout: str,
    phase: str,
    task_id: str,
    iteration: int,
    custom_filename: Optional[str] = None,
    execution_mode: str = "docker_v5",
    runtime_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a structured evidence dict compatible with EvidenceCollector."""
    return {
        "tool": tool,
        "iteration": iteration,
        "stdout": stdout,
        "command": command,
        "custom_filename": custom_filename or f"{task_id}.txt",
        "phase": phase,
        "task_id": task_id,
        "execution_mode": execution_mode,
        "runtime_meta": runtime_meta or {},
    }


# -------------------------------------------------------------------------
# ToolRunner
# -------------------------------------------------------------------------

class ToolRunner:
    """
    Executes external security tools inside Docker containers.

    Usage:
        runner = ToolRunner(ctx)
        evidence = await runner.run_tasks(tasks, phase="RT1", iteration=1)
    """

    def __init__(self, ctx: "ExecutionContext"):
        self._ctx = ctx
        self._docker = ctx.docker
        self._telemetry: "ScanTelemetry" = ctx.telemetry

    # -- single task execution -----------------------------------------

    async def run_task(
        self,
        task: Dict[str, Any],
        phase: str,
        iteration: int,
        timeout: int = 300,
    ) -> Optional[Dict[str, Any]]:
        """
        Run a single tool task inside Docker.

        Args:
            task: Dict with keys: tool, command, task_id (and optional extras).
            phase: Current RT phase (e.g. "RT1").
            iteration: Evidence iteration number.
            timeout: Max seconds for Docker execution.

        Returns:
            Evidence record dict, or None on failure.
        """
        tool = task.get("tool", "unknown")
        command = task.get("command", "")
        task_id = task.get("task_id", f"{tool}_{id(task)}")
        custom_filename = task.get("custom_filename", f"{task_id}.txt")

        self._telemetry.emit("tool.start", tool=tool, task_id=task_id,
                             phase=phase, command=command[:120])

        t0 = time.time()
        try:
            # Docker execution (sync — run in thread pool for true async)
            loop = asyncio.get_event_loop()
            res = await loop.run_in_executor(
                None,
                lambda: self._docker.run_command(command, timeout=timeout),
            )
            duration = time.time() - t0

            stdout = res.get("stdout", "")
            stderr = res.get("stderr", "")
            combined = stdout + "\n" + stderr
            exit_code = res.get("returncode", res.get("exit_code", -1))

            # Anomaly detection
            runtime_meta = {
                "duration_sec": round(duration, 2),
                "exit_code": exit_code,
            }

            has_error_kw = any(
                kw in combined.lower() for kw in _ERROR_KEYWORDS
            )

            if duration < _FAST_EXIT_THRESHOLD:
                runtime_meta["runtime_anomaly"] = True
                runtime_meta["anomaly_level"] = "strong"
                self._telemetry.emit(
                    "tool.anomaly",
                    tool=tool, task_id=task_id,
                    anomaly_level="strong",
                    duration_sec=round(duration, 2),
                )
                logger.warning(
                    f"TOOL_RUNTIME_ANOMALY [STRONG] tool={tool} "
                    f"duration={duration:.2f}s exit={exit_code}"
                )
            elif duration < _WARN_EXIT_THRESHOLD and has_error_kw:
                runtime_meta["runtime_anomaly"] = True
                runtime_meta["anomaly_level"] = "warning"
                self._telemetry.emit(
                    "tool.anomaly",
                    tool=tool, task_id=task_id,
                    anomaly_level="warning",
                    duration_sec=round(duration, 2),
                )

            evidence = _build_evidence_record(
                tool=tool,
                command=command,
                stdout=combined,
                phase=phase,
                task_id=task_id,
                iteration=iteration,
                custom_filename=custom_filename,
                runtime_meta=runtime_meta,
            )

            self._telemetry.emit(
                "tool.done",
                tool=tool, task_id=task_id,
                duration_sec=round(duration, 2),
                exit_code=exit_code,
                output_bytes=len(combined),
            )

            return evidence

        except Exception as e:
            duration = time.time() - t0
            logger.error(
                f"Tool execution failed: tool={tool} task_id={task_id} "
                f"error={e} duration={duration:.2f}s"
            )
            self._telemetry.emit(
                "tool.failed",
                tool=tool, task_id=task_id,
                error=str(e)[:200],
                duration_sec=round(duration, 2),
            )
            return None

    # -- batch execution -----------------------------------------------

    async def run_tasks(
        self,
        tasks: List[Dict[str, Any]],
        phase: str,
        iteration: int,
        timeout: int = 300,
        parallel: bool = False,
        safe_point_check: Optional[Callable] = None,
    ) -> List[Dict[str, Any]]:
        """
        Execute multiple tool tasks.

        Args:
            tasks: List of task dicts.
            phase: Current RT phase.
            iteration: Evidence iteration number.
            timeout: Per-task timeout.
            parallel: If True, run via asyncio.gather (use for independent tasks).
            safe_point_check: Optional callback to poll operator PAUSE/STOP.

        Returns:
            List of evidence records (None entries filtered out).
        """
        if not tasks:
            return []

        if parallel and len(tasks) > 1:
            # Parallel execution — only safe for independent tasks
            logger.info(
                f"[ToolRunner] Running {len(tasks)} tasks in PARALLEL "
                f"for {phase}"
            )
            coros = [
                self.run_task(task, phase, iteration, timeout)
                for task in tasks
            ]
            results = await asyncio.gather(*coros, return_exceptions=True)

            evidence_list = []
            for r in results:
                if isinstance(r, Exception):
                    logger.error(f"Parallel task failed: {r}")
                elif r is not None:
                    evidence_list.append(r)
            return evidence_list

        else:
            # Sequential execution with safe-point polling
            evidence_list = []
            for task in tasks:
                if safe_point_check:
                    safe_point_check(phase)

                result = await self.run_task(task, phase, iteration, timeout)
                if result is not None:
                    evidence_list.append(result)

            return evidence_list

    # -- specialized builders ------------------------------------------

    @staticmethod
    def build_sqlmap_command(
        candidate: Dict[str, Any],
        level: int = 1,
        risk: int = 1,
        batch: bool = True,
    ) -> str:
        """
        Build a sqlmap command string from an RT3 candidate dict.

        Handles GET params, POST forms, template URLs.
        """
        url = candidate.get("url", "")
        param = candidate.get("param", "")
        method = candidate.get("method", "GET").upper()
        is_form = candidate.get("is_form", False)
        param_loc = candidate.get("param_location", "query")

        base_flags = f"--batch --random-agent --level={level} --risk={risk}"

        if is_form or param_loc == "form_input" or method == "POST":
            value = candidate.get("value", "") or "test"
            return (
                f'sqlmap -u "{url}" '
                f'--data="{param}={value}" '
                f'{base_flags} --forms'
            )

        if param and (f"{param}=" in url or f"{param}&" in url):
            return f'sqlmap -u "{url}" -p "{param}" {base_flags}'

        if param:
            sep = "&" if "?" in url else "?"
            test_url = f"{url}{sep}{param}=test"
            return f'sqlmap -u "{test_url}" -p "{param}" {base_flags}'

        # No specific param — let sqlmap crawl forms
        return f'sqlmap -u "{url}" --forms {base_flags}'
