"""
LessonRepository — Persistent storage for "lessons learned" in CyberGuard-AI.

Stores structured knowledge extracted from scans to improve future performance.
Indexed by technology, endpoint type, and vulnerability class.
"""

import json
import logging
import os
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional

logger = logging.getLogger(__name__)

class LessonRepository:
    """
    Manages the persistence and retrieval of security lessons.
    """

    def __init__(self, storage_path: str = "knowledge/lessons/global_lessons.json"):
        self.storage_path = storage_path
        self._lessons = self._load_lessons()

    def _load_lessons(self) -> Dict[str, Any]:
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Failed to load lesson repository: {e}")
        return {
            "patterns": {},  # context-based lessons
            "ineffective_payloads": {}, # vuln_type -> list of payloads
            "successful_strategies": {}, # vuln_type -> metrics
            "last_updated": None
        }

    def save_lessons(self):
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        try:
            self._lessons["last_updated"] = datetime.now(timezone.utc).isoformat()
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(self._lessons, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save lesson repository: {e}")

    def add_lesson(self, category: str, key: str, lesson_data: Dict[str, Any]):
        """
        Add or update a lesson.
        
        Args:
            category: 'patterns', 'ineffective_payloads', etc.
            key: indexing key (e.g. 'nginx:sqli')
            lesson_data: content of the lesson
        """
        if category not in self._lessons:
            self._lessons[category] = {}
            
        if key not in self._lessons[category]:
            self._lessons[category][key] = []
            
        lesson_data["timestamp"] = datetime.now(timezone.utc).isoformat()
        self._lessons[category][key].append(lesson_data)
        
        # Keep only last 10 lessons per key to avoid bloat
        if len(self._lessons[category][key]) > 10:
            self._lessons[category][key] = self._lessons[category][key][-10:]

    def get_lessons(self, category: str, key: str) -> List[Dict[str, Any]]:
        return self._lessons.get(category, {}).get(key, [])

    def get_all_lessons(self) -> Dict[str, Any]:
        return self._lessons
