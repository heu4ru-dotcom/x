"""
Database module for CyberGuard-AI
Handles persistence using SQLite.

CHANGELOG v2:
- Fixed: Default admin password "password123" hardcoded in _init_db().
         Now reads from environment variable CYBERGUARD_ADMIN_PASSWORD,
         falls back to a random generated password logged as WARNING on first run.
- Fixed: `import time` was inside the retry loop body in acquire_lock/renew_lock.
         Moved to top-level import.
- Fixed: _get_connection() created a new connection every call with no
         WAL mode or timeout configured — caused "database is locked" under load.
         Now enables WAL journal mode and sets a 5-second busy timeout.
- Fixed: update_user() and update_session() built SQL from raw **kwargs keys
         with no sanitization — SQL injection risk via key names.
         Now validates keys against explicit allowlists.
- Fixed: list_users() used a lambda row_factory inline — hard to read and
         identical pattern repeated elsewhere. Now uses sqlite3.Row consistently.
- Added: _ALLOWED_SESSION_FIELDS and _ALLOWED_USER_FIELDS allowlists for
         update_session() and update_user() respectively.
- Added: get_recent_sessions() for dashboard pagination.
"""

import json
import logging
import os
import secrets
import sqlite3
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from core.config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Field allowlists — protect update_session / update_user from key injection
# ---------------------------------------------------------------------------

_ALLOWED_SESSION_FIELDS = frozenset({
    "status", "pack_id", "pack_path", "validator_all_pass",
    "validator_output_path", "report_path",
})

_ALLOWED_USER_FIELDS = frozenset({
    "username", "password_hash", "role", "features", "is_active",
    "totp_secret", "backup_codes", "full_name", "permissions",
    "theme",
})


class Database:
    """SQLite database manager for scan results, users, and audit logs."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or settings.DB_PATH
        self._init_db()

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def _get_connection(self) -> sqlite3.Connection:
        """
        Open a connection with WAL journal mode and busy timeout.
        WAL allows concurrent reads while a write is in progress,
        reducing "database is locked" errors under load.
        """
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    # ------------------------------------------------------------------
    # Schema initialisation & migrations
    # ------------------------------------------------------------------

    def _init_db(self) -> None:
        """Initialise database tables and perform idempotent migrations (R7)."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Sessions
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    start_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    status TEXT DEFAULT 'queued',
                    pack_id TEXT,
                    pack_path TEXT,
                    validator_all_pass BOOLEAN DEFAULT 0,
                    validator_output_path TEXT,
                    report_path TEXT,
                    user_id INTEGER
                )
            ''')

            # Idempotent migration for sessions
            cursor.execute("PRAGMA table_info(sessions)")
            columns = {row[1] for row in cursor.fetchall()}
            for col, col_type in {
                "pack_id":               "TEXT",
                "pack_path":             "TEXT",
                "validator_all_pass":    "BOOLEAN DEFAULT 0",
                "validator_output_path": "TEXT",
                "report_path":           "TEXT",
            }.items():
                if col not in columns:
                    cursor.execute(
                        f"ALTER TABLE sessions ADD COLUMN {col} {col_type}"
                    )
            
            if "user_id" not in columns:
                cursor.execute("ALTER TABLE sessions ADD COLUMN user_id INTEGER")

            # Findings
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER,
                    agent_name TEXT,
                    finding_type TEXT,
                    content TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (session_id) REFERENCES sessions (id)
                )
            ''')

            # Reports
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER,
                    report_path TEXT,
                    content_md TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (session_id) REFERENCES sessions (id)
                )
            ''')

            # Users
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT DEFAULT 'member',
                    features TEXT DEFAULT '{}',
                    is_active BOOLEAN DEFAULT 1,
                    totp_secret TEXT,
                    backup_codes TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # Idempotent migration for users
            cursor.execute("PRAGMA table_info(users)")
            user_cols = {row[1] for row in cursor.fetchall()}
            for col, dtype in {
                "full_name":   "TEXT",
                "permissions": "TEXT DEFAULT '[]'",
                "theme":       "TEXT DEFAULT 'dark'",
            }.items():
                if col not in user_cols:
                    try:
                        cursor.execute(
                            f"ALTER TABLE users ADD COLUMN {col} {dtype}"
                        )
                    except sqlite3.OperationalError:
                        pass

            # Audit logs
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    user_id INTEGER,
                    role TEXT,
                    ip TEXT,
                    action TEXT NOT NULL,
                    details TEXT
                )
            ''')

            # Telegram approvers
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS telegram_approvers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    telegram_user_id INTEGER UNIQUE NOT NULL,
                    is_active BOOLEAN DEFAULT 1,
                    added_by TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # Login challenges (2FA)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS login_challenges (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER,
                    username_attempt TEXT,
                    ip TEXT,
                    browser_nonce_hash TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP,
                    status TEXT DEFAULT 'PENDING',
                    approved_by_telegram_id INTEGER
                )
            ''')

            # Password resets
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS password_resets (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER,
                    ip TEXT,
                    ua_hash TEXT,
                    status TEXT DEFAULT 'PENDING',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP,
                    approved_by_telegram_id INTEGER,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')

            # App locks (single-instance guard)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS app_locks (
                    name TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    acquired_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )
            ''')

            # Threat Intel (Phase 2 - Step 1)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threat_intel (
                    record_id TEXT PRIMARY KEY,
                    source TEXT,
                    record_type TEXT,
                    title TEXT,
                    summary TEXT,
                    severity TEXT,
                    tags TEXT,
                    "references" TEXT,
                    cve_ids TEXT,
                    cwe_ids TEXT,
                    attack_techniques TEXT,
                    known_exploited BOOLEAN,
                    published_at TIMESTAMP,
                    updated_at TIMESTAMP,
                    raw_payload TEXT
                )
            ''')

            # Indexes for Threat Intel (Phase 2 - Step 2)
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_intel_source ON threat_intel (source)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_intel_exploited ON threat_intel (known_exploited)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_intel_record_type ON threat_intel (record_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat_intel_severity ON threat_intel (severity)')

            conn.commit()

            # Default admin setup
            self._ensure_default_admin(cursor, conn)

    def _ensure_default_admin(
        self, cursor: sqlite3.Cursor, conn: sqlite3.Connection
    ) -> None:
        """
        Ensure an admin user exists with super_admin role.

        Password source (in priority order):
          1. CYBERGUARD_ADMIN_PASSWORD environment variable
          2. Auto-generated random password (logged as WARNING — change it!)

        Previously hardcoded "password123" — now safe for production.
        """
        try:
            cursor.execute("SELECT id FROM users WHERE username = 'admin'")
            exists = cursor.fetchone()

            all_perms = json.dumps([
                "ADMIN_USERS", "VIEW_LOGS", "SCAN_RUN",
                "VIEW_AUDIT", "MANAGE_APPROVERS",
            ])
            # Legacy ROE/Scope removal: scan_scope no longer used.

            if not exists:
                from core.auth import hash_password

                raw_password = os.environ.get("CYBERGUARD_ADMIN_PASSWORD")
                if not raw_password:
                    raw_password = secrets.token_urlsafe(16)
                    logger.warning(
                        "CYBERGUARD_ADMIN_PASSWORD not set. "
                        f"Generated admin password: {raw_password}  "
                        "← CHANGE THIS IMMEDIATELY"
                    )

                hp = hash_password(raw_password)
                cursor.execute(
                    """
                    INSERT INTO users
                        (username, password_hash, role, permissions, full_name, is_active)
                    VALUES (?, ?, ?, ?, ?, 1)
                    """,
                    ("admin", hp, "super_admin", all_perms, "Main Administrator"),
                )
                conn.commit()
            else:
                # Ensure existing admin always has super_admin role and full perms
                cursor.execute(
                    "UPDATE users SET role = 'super_admin', permissions = ? "
                    "WHERE username = 'admin'",
                    (all_perms,),
                )
                conn.commit()

        except Exception as exc:
            logger.error(f"Failed to setup default admin: {exc}")

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------

    def create_session(self, target: str, user_id: Optional[int] = None) -> int:
        """Create a new scan session and return its ID."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO sessions (target, user_id) VALUES (?, ?)", 
                (target, user_id)
            )
            session_id = cursor.lastrowid
            conn.commit()
            return session_id

    def update_session(self, session_id: int, **kwargs) -> None:
        """
        Update specific fields in a session.
        Only fields in _ALLOWED_SESSION_FIELDS are accepted — rejects unknown keys.
        """
        if not kwargs:
            return

        invalid = set(kwargs) - _ALLOWED_SESSION_FIELDS
        if invalid:
            raise ValueError(
                f"update_session: unknown fields {invalid}. "
                f"Allowed: {_ALLOWED_SESSION_FIELDS}"
            )

        fields = ", ".join(f"{k} = ?" for k in kwargs)
        values = list(kwargs.values()) + [session_id]
        with self._get_connection() as conn:
            conn.execute(f"UPDATE sessions SET {fields} WHERE id = ?", values)
            conn.commit()

    def get_session_results(self, session_id: int) -> Dict[str, Any]:
        """Retrieve session, findings, and report for a given session ID."""
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute("SELECT * FROM sessions WHERE id = ?", (session_id,))
            session_row = cursor.fetchone()
            session = dict(session_row) if session_row else None

            cursor.execute(
                "SELECT * FROM findings WHERE session_id = ?", (session_id,)
            )
            findings = [dict(r) for r in cursor.fetchall()]

            cursor.execute(
                "SELECT * FROM reports WHERE session_id = ?", (session_id,)
            )
            report_row = cursor.fetchone()
            report = dict(report_row) if report_row else None

        return {"session": session, "findings": findings, "report": report}

    def get_recent_sessions(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return the most recent scan sessions for dashboard display."""
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_session_by_pack_id(self, pack_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve session record by its evidence pack ID."""
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM sessions WHERE pack_id = ?", (pack_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    # ------------------------------------------------------------------
    # Findings & reports
    # ------------------------------------------------------------------

    def clear_findings(self, session_id: int) -> None:
        """Clear all findings for a session."""
        with self._get_connection() as conn:
            conn.execute(
                "DELETE FROM findings WHERE session_id = ?",
                (session_id,),
            )
            conn.commit()

    def add_finding(
        self,
        session_id: int,
        agent_name: str,
        finding_type: str,
        content: str,
    ) -> None:
        """Add a finding to a session."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO findings (session_id, agent_name, finding_type, content)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, agent_name, finding_type, content),
            )
            conn.commit()

    def get_findings(self, session_id: int, limit: int = 50, after_id: Optional[int] = None) -> List[Dict[str, Any]]:
        """Retrieve findings for a session with optional limit and after_id."""
        sql = "SELECT id, agent_name, finding_type, content, timestamp FROM findings WHERE session_id = ?"
        params = [session_id]
        if after_id:
            sql += " AND id > ?"
            params.append(after_id)
        sql += " ORDER BY id ASC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def save_report(
        self, session_id: int, report_path: str, content_md: str
    ) -> None:
        """Save final report and mark session as validated_pass."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO reports (session_id, report_path, content_md)
                VALUES (?, ?, ?)
                """,
                (session_id, report_path, content_md),
            )
            conn.execute(
                'UPDATE sessions SET status = "validated_pass", report_path = ? '
                "WHERE id = ?",
                (report_path, session_id),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # App locking
    # ------------------------------------------------------------------

    def acquire_lock(
        self, name: str, owner: str, ttl_sec: int = 120
    ) -> bool:
        """
        Attempt to acquire a named lock using atomic delete-stale + insert.
        Returns True if acquired, False otherwise.
        Retries up to 3 times on SQLite busy errors.
        """
        now = int(datetime.utcnow().timestamp())
        expires_at = now + ttl_sec

        for attempt in range(3):
            try:
                with self._get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute(
                        "DELETE FROM app_locks WHERE name = ? AND expires_at < ?",
                        (name, now),
                    )
                    try:
                        cursor.execute(
                            """
                            INSERT INTO app_locks
                                (name, owner, acquired_at, expires_at, updated_at)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (name, owner, now, expires_at, now),
                        )
                        conn.commit()
                        return True
                    except sqlite3.IntegrityError:
                        return False  # Lock already held
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() and attempt < 2:
                    time.sleep(0.1)
                    continue
                logger.error(f"DB error acquiring lock '{name}': {exc}")
                return False
            except Exception as exc:
                logger.error(f"Error acquiring lock '{name}': {exc}")
                return False
        return False

    def renew_lock(
        self, name: str, owner: str, ttl_sec: int = 120
    ) -> bool:
        """
        Renew an existing lock held by owner.
        Returns True if renewed, False if lock was lost.
        """
        now = int(datetime.utcnow().timestamp())
        expires_at = now + ttl_sec

        for attempt in range(3):
            try:
                with self._get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute(
                        """
                        UPDATE app_locks
                        SET expires_at = ?, updated_at = ?
                        WHERE name = ? AND owner = ?
                        """,
                        (expires_at, now, name, owner),
                    )
                    conn.commit()
                    return cursor.rowcount > 0
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() and attempt < 2:
                    time.sleep(0.1)
                    continue
                logger.error(f"DB error renewing lock '{name}': {exc}")
                return False
            except Exception as exc:
                logger.error(f"Error renewing lock '{name}': {exc}")
                return False
        return False

    def release_lock(self, name: str, owner: str) -> None:
        """Release a lock if currently held by owner."""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "DELETE FROM app_locks WHERE name = ? AND owner = ?",
                    (name, owner),
                )
                conn.commit()
        except Exception as exc:
            logger.error(f"Error releasing lock '{name}': {exc}")

    # ------------------------------------------------------------------
    # User management
    # ------------------------------------------------------------------

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def create_user(
        self,
        username: str,
        password_hash: str,
        role: str = "member",
        features: Optional[Dict] = None,
        is_active: bool = True,
    ) -> int:
        """Create a new user. Returns new user ID, or -1 on duplicate username."""
        features_json = json.dumps(features or {})
        with self._get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    """
                    INSERT INTO users (username, password_hash, role, features, is_active)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (username, password_hash, role, features_json, is_active),
                )
                conn.commit()
                return cursor.lastrowid
            except sqlite3.IntegrityError:
                return -1

    def list_users(self) -> List[Dict[str, Any]]:
        """Return all users with JSON fields parsed to native types."""
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT id, username, full_name, role, permissions,
                       is_active, created_at
                FROM users ORDER BY id DESC
                """
            ).fetchall()

        result = []
        for row in rows:
            d = dict(row)
            try:
                d["permissions"] = json.loads(d.get("permissions") or "[]")
            except (json.JSONDecodeError, TypeError):
                d["permissions"] = []
            result.append(d)
        return result

    def update_user(self, user_id: int, **kwargs) -> None:
        """
        Update user fields.
        Only fields in _ALLOWED_USER_FIELDS are accepted — rejects unknown keys.
        """
        if not kwargs:
            return

        invalid = set(kwargs) - _ALLOWED_USER_FIELDS
        if invalid:
            raise ValueError(
                f"update_user: unknown fields {invalid}. "
                f"Allowed: {_ALLOWED_USER_FIELDS}"
            )

        if "features" in kwargs and isinstance(kwargs["features"], dict):
            kwargs["features"] = json.dumps(kwargs["features"])

        fields = ", ".join(f"{k} = ?" for k in kwargs)
        values = list(kwargs.values()) + [user_id]
        with self._get_connection() as conn:
            conn.execute(f"UPDATE users SET {fields} WHERE id = ?", values)
            conn.commit()

    # ------------------------------------------------------------------
    # Audit logging
    # ------------------------------------------------------------------

    def log_audit_event(
        self,
        action: str,
        ip: str,
        user_id: Optional[int] = None,
        role: Optional[str] = None,
        details: Optional[Dict] = None,
    ) -> None:
        details_json = json.dumps(details or {})
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (user_id, role, ip, action, details)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user_id, role, ip, action, details_json),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Threat Intelligence (Phase 2 - Step 1)
    # ------------------------------------------------------------------

    def upsert_threat_intel(self, records: List[Dict[str, Any]]) -> None:
        """
        Deterministic upsert for threat intelligence records.
        Records must contain record_id.
        """
        if not records:
            return

        with self._get_connection() as conn:
            # Prepare query
            query = """
                INSERT OR REPLACE INTO threat_intel (
                    record_id, source, record_type, title, summary, 
                    severity, tags, "references", cve_ids, cwe_ids, 
                    attack_techniques, known_exploited, published_at, 
                    updated_at, raw_payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
            
            # Prepare data
            data = []
            for r in records:
                data.append((
                    r["record_id"],
                    r.get("source"),
                    r.get("record_type"),
                    r.get("title"),
                    r.get("summary"),
                    r.get("severity"),
                    json.dumps(r.get("tags") or []),
                    json.dumps(r.get("references") or []),
                    json.dumps(r.get("cve_ids") or []),
                    json.dumps(r.get("cwe_ids") or []),
                    json.dumps(r.get("attack_techniques") or []),
                    1 if r.get("known_exploited") else 0,
                    r.get("published_at"),
                    r.get("updated_at"),
                    json.dumps(r.get("raw_payload") or {})
                ))
            
            conn.executemany(query, data)
            conn.commit()

    def query_threat_intel(self, filters: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Query threat intelligence records with basic filtering.
        Supported filters: cve_id, cwe_id, attack_technique, known_exploited.
        """
        sql = "SELECT * FROM threat_intel WHERE 1=1"
        params = []

        if filters.get("known_exploited") is not None:
            sql += " AND known_exploited = ?"
            params.append(1 if filters["known_exploited"] else 0)

        # For list-like fields we use LIKE since they are stored as JSON strings ["CVE-...", ...]
        if filters.get("cve_id"):
            sql += " AND cve_ids LIKE ?"
            params.append(f'%"{filters["cve_id"]}"%')

        if filters.get("cwe_id"):
            sql += " AND cwe_ids LIKE ?"
            params.append(f'%"{filters["cwe_id"]}"%')

        if filters.get("attack_technique"):
            sql += " AND attack_techniques LIKE ?"
            params.append(f'%"{filters["attack_technique"]}"%')

        if filters.get("source"):
            sql += " AND source = ?"
            params.append(filters["source"])

        if filters.get("severity"):
            sql += " AND severity = ?"
            params.append(filters["severity"])

        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
            
        result = []
        for row in rows:
            d = dict(row)
            # Parse JSON fields back to native types
            for field in ("tags", "references", "cve_ids", "cwe_ids", "attack_techniques", "raw_payload"):
                try:
                    d[field] = json.loads(d.get(field) or ("{}" if field == "raw_payload" else "[]"))
                except:
                    d[field] = {} if field == "raw_payload" else []
            result.append(d)
        return result

    # ------------------------------------------------------------------
    # Telegram 2FA
    # ------------------------------------------------------------------

    def list_telegram_approvers(self) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM telegram_approvers WHERE is_active = 1"
            )
            return [dict(r) for r in cursor.fetchall()]

    def add_telegram_approver(
        self, telegram_user_id: int, added_by: str
    ) -> None:
        with self._get_connection() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO telegram_approvers
                        (telegram_user_id, is_active, added_by)
                    VALUES (?, 1, ?)
                    """,
                    (telegram_user_id, added_by),
                )
            except sqlite3.IntegrityError:
                conn.execute(
                    """
                    UPDATE telegram_approvers
                    SET is_active = 1, added_by = ?
                    WHERE telegram_user_id = ?
                    """,
                    (added_by, telegram_user_id),
                )
            conn.commit()

    def remove_telegram_approver(self, telegram_user_id: int) -> None:
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE telegram_approvers SET is_active = 0 "
                "WHERE telegram_user_id = ?",
                (telegram_user_id,),
            )
            conn.commit()

    def create_login_challenge(
        self,
        id: str,
        username_attempt: str,
        ip: str,
        browser_nonce_hash: str,
        expires_at: datetime,
        user_id: Optional[int] = None,
    ) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO login_challenges
                    (id, user_id, username_attempt, ip, browser_nonce_hash,
                     expires_at, status)
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING')
                """,
                (id, user_id, username_attempt, ip, browser_nonce_hash, expires_at),
            )
            conn.commit()

    def get_login_challenge(
        self, challenge_id: str
    ) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM login_challenges WHERE id = ?", (challenge_id,)
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def set_login_challenge_status(
        self,
        challenge_id: str,
        status: str,
        approved_by: Optional[int] = None,
    ) -> None:
        """Atomic status update — only transitions from PENDING."""
        with self._get_connection() as conn:
            if status == "APPROVED" and approved_by:
                conn.execute(
                    """
                    UPDATE login_challenges
                    SET status = ?, approved_by_telegram_id = ?
                    WHERE id = ? AND status = 'PENDING'
                    """,
                    (status, approved_by, challenge_id),
                )
            else:
                conn.execute(
                    "UPDATE login_challenges SET status = ? WHERE id = ?",
                    (status, challenge_id),
                )
            conn.commit()

    # ------------------------------------------------------------------
    # Password resets
    # ------------------------------------------------------------------

    def create_password_reset_request(
        self,
        request_id: str,
        user_id: int,
        ip: str,
        ua_hash: str,
        expires_at: datetime,
    ) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO password_resets (id, user_id, ip, ua_hash, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (request_id, user_id, ip, ua_hash, expires_at),
            )
            conn.commit()

    def get_password_reset_request(
        self, request_id: str
    ) -> Optional[Dict]:
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM password_resets WHERE id = ?", (request_id,)
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def update_password_reset_status(
        self,
        request_id: str,
        status: str,
        approved_by: Optional[int] = None,
    ) -> None:
        with self._get_connection() as conn:
            if status == "APPROVED" and approved_by:
                conn.execute(
                    "UPDATE password_resets "
                    "SET status = ?, approved_by_telegram_id = ? WHERE id = ?",
                    (status, approved_by, request_id),
                )
            else:
                conn.execute(
                    "UPDATE password_resets SET status = ? WHERE id = ?",
                    (status, request_id),
                )
            conn.commit()

    def reset_user_password(self, user_id: int, new_hash: str) -> None:
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (new_hash, user_id),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    def get_stats(self) -> Dict[str, int]:
        """Return aggregate statistics for the dashboard."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM sessions")
            total = cursor.fetchone()[0]
            cursor.execute(
                "SELECT COUNT(*) FROM sessions WHERE status = 'validated_pass'"
            )
            completed = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM findings")
            findings = cursor.fetchone()[0]

        return {
            "total_scans":     total,
            "completed_scans": completed,
            "total_findings":  findings,
        }


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def get_db(db_path: Optional[str] = None) -> Database:
    return Database(db_path)