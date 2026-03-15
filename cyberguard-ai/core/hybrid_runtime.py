"""
Hybrid Execution Runtime for CyberGuard-AI.

Separates AI-heavy tasks (LLM inference, analysis) from I/O-bound tasks
(network scanning, tool execution) using an async task queue with priorities.

Design:
    - ScanWorkerPool: Manages concurrent scanning tasks (I/O-bound)
    - AIWorkerQueue: Serial queue for GPU/memory-heavy AI operations
    - TaskScheduler: Routes tasks to the appropriate pool
    - Priority levels: CRITICAL > HIGH > MEDIUM > LOW

This enables scanning 100+ targets concurrently while AI analysis
runs sequentially to avoid GPU/memory contention.
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Coroutine, Dict, List, Optional
from collections import defaultdict

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Priority Levels
# ---------------------------------------------------------------------------

class Priority(IntEnum):
    """Task priority levels (lower value = higher priority)."""
    CRITICAL = 0   # Integrity violations, security alerts
    HIGH = 1       # Active exploitation, vulnerability confirmation
    MEDIUM = 2     # Standard scanning, enumeration
    LOW = 3        # Background tasks, report generation


# ---------------------------------------------------------------------------
# Task Definition
# ---------------------------------------------------------------------------

@dataclass(order=True)
class Task:
    """A unit of work to be executed by the runtime."""
    priority: Priority
    task_id: str = field(compare=False)
    task_type: str = field(compare=False)  # "scan" or "ai"
    target: str = field(compare=False, default="")
    payload: Dict[str, Any] = field(compare=False, default_factory=dict)
    created_at: float = field(compare=False, default_factory=time.time)
    status: str = field(compare=False, default="queued")  # queued, running, done, failed
    result: Any = field(compare=False, default=None)
    error: Optional[str] = field(compare=False, default=None)


# ---------------------------------------------------------------------------
# Worker Pools
# ---------------------------------------------------------------------------

class ScanWorkerPool:
    """
    Concurrent pool for I/O-bound scanning tasks.
    Uses asyncio semaphore to limit concurrency.
    """

    def __init__(self, max_workers: int = 10):
        self.max_workers = max_workers
        self.semaphore = asyncio.Semaphore(max_workers)
        self.active_tasks: Dict[str, Task] = {}
        self.completed: List[Task] = []
        self._stats = {"submitted": 0, "completed": 0, "failed": 0}

    async def submit(self, task: Task, handler: Callable) -> Task:
        """Submit a scan task to the pool."""
        self._stats["submitted"] += 1
        task.status = "queued"
        self.active_tasks[task.task_id] = task

        async with self.semaphore:
            task.status = "running"
            logger.info(f"[SCAN_POOL] Running: {task.task_id} target={task.target}")
            try:
                if asyncio.iscoroutinefunction(handler):
                    task.result = await handler(task)
                else:
                    task.result = await asyncio.to_thread(handler, task)
                task.status = "done"
                self._stats["completed"] += 1
            except Exception as e:
                task.status = "failed"
                task.error = str(e)
                self._stats["failed"] += 1
                logger.error(f"[SCAN_POOL] Failed: {task.task_id} — {e}")
            finally:
                self.active_tasks.pop(task.task_id, None)
                self.completed.append(task)

        return task

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            "active": len(self.active_tasks),
            "max_workers": self.max_workers,
        }


class AIWorkerQueue:
    """
    Serial queue for AI/LLM tasks that require GPU or high memory.
    Tasks are processed one at a time to avoid resource contention.
    """

    def __init__(self):
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        self._running = False
        self._current_task: Optional[Task] = None
        self.completed: List[Task] = []
        self._stats = {"submitted": 0, "completed": 0, "failed": 0}

    async def submit(self, task: Task, handler: Callable) -> None:
        """Submit an AI task to the queue."""
        self._stats["submitted"] += 1
        task.status = "queued"
        await self._queue.put((task.priority, task, handler))
        logger.info(f"[AI_QUEUE] Queued: {task.task_id} priority={task.priority.name}")

    async def start(self) -> None:
        """Start processing the AI queue."""
        if self._running:
            return
        self._running = True
        logger.info("[AI_QUEUE] Worker started")
        while self._running:
            try:
                priority, task, handler = await asyncio.wait_for(
                    self._queue.get(), timeout=1.0
                )
            except asyncio.TimeoutError:
                continue

            self._current_task = task
            task.status = "running"
            logger.info(f"[AI_QUEUE] Processing: {task.task_id}")

            try:
                if asyncio.iscoroutinefunction(handler):
                    task.result = await handler(task)
                else:
                    task.result = await asyncio.to_thread(handler, task)
                task.status = "done"
                self._stats["completed"] += 1
            except Exception as e:
                task.status = "failed"
                task.error = str(e)
                self._stats["failed"] += 1
                logger.error(f"[AI_QUEUE] Failed: {task.task_id} — {e}")
            finally:
                self._current_task = None
                self.completed.append(task)
                self._queue.task_done()

    async def stop(self) -> None:
        """Stop the AI queue worker."""
        self._running = False
        logger.info("[AI_QUEUE] Worker stopped")

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            "queue_size": self._queue.qsize(),
            "current_task": self._current_task.task_id if self._current_task else None,
        }


# ---------------------------------------------------------------------------
# Task Scheduler
# ---------------------------------------------------------------------------

class TaskScheduler:
    """
    Routes tasks to the appropriate worker pool based on task_type.
    Provides unified stats and task tracking.
    """

    def __init__(self, scan_workers: int = 10):
        self.scan_pool = ScanWorkerPool(max_workers=scan_workers)
        self.ai_queue = AIWorkerQueue()
        self._all_tasks: Dict[str, Task] = {}
        self._handlers: Dict[str, Callable] = {}

    def register_handler(self, task_type: str, handler: Callable) -> None:
        """Register a handler function for a task type."""
        self._handlers[task_type] = handler
        logger.info(f"[SCHEDULER] Registered handler: {task_type}")

    async def submit(self, task: Task) -> None:
        """Submit a task to the appropriate pool."""
        self._all_tasks[task.task_id] = task

        handler = self._handlers.get(task.task_type)
        if not handler:
            task.status = "failed"
            task.error = f"No handler registered for type: {task.task_type}"
            logger.error(f"[SCHEDULER] {task.error}")
            return

        if task.task_type == "ai":
            await self.ai_queue.submit(task, handler)
        else:
            # All other types go to the scan pool (I/O-bound)
            asyncio.create_task(self.scan_pool.submit(task, handler))

    async def start(self) -> None:
        """Start the AI worker queue."""
        asyncio.create_task(self.ai_queue.start())
        logger.info("[SCHEDULER] Task Scheduler started")

    async def stop(self) -> None:
        """Stop all workers."""
        await self.ai_queue.stop()
        logger.info("[SCHEDULER] Task Scheduler stopped")

    def get_task(self, task_id: str) -> Optional[Task]:
        """Get task by ID."""
        return self._all_tasks.get(task_id)

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "total_tasks": len(self._all_tasks),
            "scan_pool": self.scan_pool.stats,
            "ai_queue": self.ai_queue.stats,
        }
