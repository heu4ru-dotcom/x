import os
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../')))

from storage.vector_db import get_vector_db

def ingest_lesson():
    db = get_vector_db()
    lesson = """
    LESSON LEARNED: The target kf.iq reports a 404 for /admin/config.php. 
    Previously, the system incorrectly identified this as a sensitive file exposure.
    Avoid reporting /admin/config.php findings on kf.iq as they are verified false positives.
    Always cross-verify Nikto 'Found' results with response body content and specific 404 patterns.
    """
    db.add_knowledge(
        text=lesson,
        metadata={"source": "user_feedback", "target": "kf.iq", "type": "lesson_learned", "outcome": "false_positive"}
    )
    print("Lesson learned has been ingested into ChromaDB.")

if __name__ == "__main__":
    ingest_lesson()
