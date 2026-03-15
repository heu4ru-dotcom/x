"""
SessionStore — Manages captured HTTP sessions, authentication states, and tokens.

Maintains a record of unique sessions identified by cookies or auth headers,
enabling authenticated replay and stateful scanning.
"""

import json
import logging
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Set
from datetime import datetime

logger = logging.getLogger(__name__)

@dataclass
class SessionState:
    """Represents a lifecycle-tracked session."""
    session_id: str
    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)  # Auth headers, etc.
    last_seen: str = field(default_factory=lambda: datetime.now().isoformat())
    is_authenticated: bool = False
    metadata: Dict[str, any] = field(default_factory=dict)

class SessionStore:
    """
    Storage for intercepted sessions.
    
    Acts as a repository for authentication artifacts (JWTs, Session IDs, CSRF tokens)
    discovered during passive interception.
    """
    
    def __init__(self):
        self._sessions: Dict[str, SessionState] = {}
        self._auth_tokens: Set[str] = set()

    def update_session(self, session_id: str, cookies: Dict[str, str], headers: Dict[str, str]):
        """Update or create a session entry."""
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionState(session_id=session_id)
            logger.debug(f"New session discovered: {session_id}")

        session = self._sessions[session_id]
        session.cookies.update(cookies)
        
        # Track interesting auth headers
        auth_headers = ["authorization", "x-api-key", "x-auth-token"]
        for h in auth_headers:
            val = headers.get(h) or headers.get(h.capitalize())
            if val:
                session.headers[h] = val
                session.is_authenticated = True
                self._auth_tokens.add(val)
        
        session.last_seen = datetime.now().isoformat()

    def get_session(self, session_id: str) -> Optional[SessionState]:
        return self._sessions.get(session_id)

    def get_all_sessions(self) -> List[SessionState]:
        return list(self._sessions.values())

    def get_active_auth_headers(self) -> List[Dict[str, str]]:
        """Returns headers for all authenticated sessions."""
        return [s.headers for s in self._sessions.values() if s.is_authenticated]

    def clear(self):
        self._sessions.clear()
        self._auth_tokens.clear()

    def to_dict(self) -> Dict[str, any]:
        return {
            "sessions": {sid: asdict(s) for sid, s in self._sessions.items()},
            "auth_tokens_count": len(self._auth_tokens)
        }
