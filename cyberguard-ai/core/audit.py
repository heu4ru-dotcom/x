"""
Audit Logging Module for CyberGuard-AI.
Handles structured logging of security events to JSONL files.
STRICT: Sanitize all inputs. Never log secrets.
"""

import os
import json
import logging
from datetime import datetime
from typing import Dict, Optional, Any

# Configure Log Paths
LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
os.makedirs(LOG_DIR, exist_ok=True)

AUDIT_WEB_LOG = os.path.join(LOG_DIR, "audit_web.log")
AUDIT_TELEGRAM_LOG = os.path.join(LOG_DIR, "audit_auth_telegram.log")

def sanitize(data: Any) -> Any:
    """Recursively sanitize dictionary to remove secrets."""
    if isinstance(data, dict):
        return {k: sanitize(v) for k, v in data.items() if "token" not in k.lower() and "secret" not in k.lower() and "password" not in k.lower()}
    elif isinstance(data, list):
        return [sanitize(i) for i in data]
    else:
        return data

def _append_log(file_path: str, event: Dict):
    """Append event to JSONL file."""
    try:
        with open(file_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception as e:
        # Fallback to standard logging if file write fails
        logging.error(f"Audit Log Failure ({file_path}): {e}")

def log_web_event(action: str, ip: str, user_id: Optional[int] = None, role: Optional[str] = None, details: Optional[Dict] = None):
    """Log a web security event."""
    event = {
        "timestamp": datetime.utcnow().isoformat(),
        "type": "WEB",
        "action": action,
        "ip": ip,
        "user_id": user_id,
        "role": role,
        "details": sanitize(details or {})
    }
    _append_log(AUDIT_WEB_LOG, event)
    
    # Also log to DB if possible (optional, but good for admin UI)
    try:
        from storage.database import get_db
        db = get_db()
        db.log_audit_event(action, ip, user_id, role, sanitize(details))
    except Exception:
        pass

def log_telegram_event(action: str, telegram_user_id: int, challenge_id: str, status: str):
    """Log a Telegram 2FA event."""
    event = {
        "timestamp": datetime.utcnow().isoformat(),
        "type": "TELEGRAM_2FA",
        "action": action,
        "telegram_user_id": telegram_user_id,
        "challenge_id": challenge_id,
        "status": status
    }
    _append_log(AUDIT_TELEGRAM_LOG, event)
