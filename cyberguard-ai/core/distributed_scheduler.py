"""
DistributedScheduler — Worker orchestration for CyberGuard-AI.

Enables distributed scanning by managing a job queue and assigning
scan tasks to registered worker nodes.
"""

import logging
import uuid
from typing import Dict, List, Any, Optional
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class DistributedScheduler:
    """
    Orchestrates scan jobs across a cluster of workers.
    """

    def __init__(self):
        self._workers = {} # worker_id -> metadata
        self._jobs = {}    # job_id -> metadata

    def register_worker(self, worker_id: str, capacity: int = 1):
        self._workers[worker_id] = {
            "id": worker_id,
            "capacity": capacity,
            "running_scans": 0,
            "last_seen": datetime.now(timezone.utc).isoformat()
        }
        logger.info(f"Worker {worker_id} registered with capacity {capacity}")

    def submit_scan(self, target: str, profile: str = "default") -> str:
        job_id = str(uuid.uuid4())
        self._jobs[job_id] = {
            "id": job_id,
            "target": target,
            "profile": profile,
            "status": "pending",
            "worker_id": None,
            "submitted_at": datetime.now(timezone.utc).isoformat()
        }
        
        # Immediate attempt to schedule
        self._schedule_pending()
        return job_id

    def _schedule_pending(self):
        pending = [j for j in self._jobs.values() if j["status"] == "pending"]
        if not pending:
            return

        for job in pending:
            # Find available worker (simple load balancing)
            available = [w for w in self._workers.values() if w["running_scans"] < w["capacity"]]
            if available:
                worker = sorted(available, key=lambda x: x["running_scans"])[0]
                self._assign_job(job["id"], worker["id"])

    def _assign_job(self, job_id: str, worker_id: str):
        self._jobs[job_id]["status"] = "assigned"
        self._jobs[job_id]["worker_id"] = worker_id
        self._workers[worker_id]["running_scans"] += 1
        logger.info(f"Assigned job {job_id} ({self._jobs[job_id]['target']}) to worker {worker_id}")

    def get_job_status(self, job_id: str) -> Optional[Dict[str, Any]]:
        return self._jobs.get(job_id)

    def worker_heartbeat(self, worker_id: str):
        if worker_id in self._workers:
            self._workers[worker_id]["last_seen"] = datetime.now(timezone.utc).isoformat()
