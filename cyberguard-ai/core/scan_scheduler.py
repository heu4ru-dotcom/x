"""
ScanScheduler — Automated scan job orchestration for CyberGuard-AI.

Supports scheduling scans at regular intervals and managing the scan queue.
"""

import asyncio
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable

logger = logging.getLogger(__name__)

class ScanJob:
    def __init__(self, target: str, interval_hours: int, last_run: Optional[datetime] = None):
        self.target = target
        self.interval_hours = interval_hours
        self.last_run = last_run

class ScanScheduler:
    """
    Orchestrates periodic scan tasks.
    """

    def __init__(self, scan_fn: Callable):
        """
        Args:
            scan_fn: Async function that takes a target and runs a scan.
        """
        self._scan_fn = scan_fn
        self._jobs: Dict[str, ScanJob] = {}
        self._running = False

    def add_job(self, target: str, interval_hours: int):
        self._jobs[target] = ScanJob(target, interval_hours)
        logger.info(f"Scheduled scan for {target} every {interval_hours} hours.")

    async def start(self):
        self._running = True
        logger.info("ScanScheduler started.")
        while self._running:
            now = datetime.now()
            for target, job in self._jobs.items():
                if job.last_run is None or (now - job.last_run).total_seconds() >= job.interval_hours * 3600:
                    logger.info(f"Starting scheduled scan for {target}")
                    job.last_run = now
                    # Run in background to not block the scheduler loop
                    asyncio.create_task(self._run_scan(target))
            
            await asyncio.sleep(60)  # Check every minute

    def stop(self):
        self._running = False
        logger.info("ScanScheduler stopped.")

    async def _run_scan(self, target: str):
        try:
            await self._scan_fn(target)
            logger.info(f"Scheduled scan for {target} completed successfully.")
        except Exception as e:
            logger.error(f"Scheduled scan for {target} failed: {e}")
            
    def get_status(self) -> List[Dict[str, Any]]:
        return [
            {
                "target": j.target,
                "interval": j.interval_hours,
                "last_run": j.last_run.isoformat() if j.last_run else None
            }
            for j in self._jobs.values()
        ]
