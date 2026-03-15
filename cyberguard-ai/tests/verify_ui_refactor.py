
import unittest
import os
import sys
import json
import tempfile
import sqlite3
from fastapi.testclient import TestClient
from unittest.mock import MagicMock, patch

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ui.web.app import app, get_current_user
from ui.web.user_routes import login_required
from ui.web.admin_routes import admin_required
from storage.database import Database, get_db
from core.auth import validate_scan_target
from ui.web import middleware

class TestUIRefactor(unittest.TestCase):
    def setUp(self):
        # 0. Allow TestClient IP
        if "testclient" not in middleware.ALLOWED_ADMIN_IPS:
            middleware.ALLOWED_ADMIN_IPS.append("testclient")

        # 1. Setup Temp DB
        self.db_fd, self.db_path = tempfile.mkstemp()
        os.close(self.db_fd) # Close handle so SQLite can use it freely
        self.db = Database(self.db_path)
        
        # 2. Patch get_db in modules
        self.patchers = [
            patch("ui.web.admin_routes.get_db", return_value=self.db),
            patch("ui.web.user_routes.get_db", return_value=self.db),
            patch("ui.web.auth_routes.get_db", return_value=self.db),
            patch("ui.web.app.get_db", return_value=self.db),
        ]
        for p in self.patchers:
            p.start()
            
        self.client = TestClient(app)
        
        # Inject CSRF for testing
        self.csrf_token = "test-csrf-token"
        self.client.cookies.set("csrf_token", self.csrf_token)
        self.client.headers["X-CSRF-Token"] = self.csrf_token
        
        # 3. Create Test Users
        self.admin_id = self.db.create_user("admin", "hash123", role="admin", features={"can_scan": True}, is_active=True)
        self.user_id = self.db.create_user("user", "hash456", role="member", features={}, is_active=True)
        
        # Defaults
        self.set_user_context(self.user_id, "member")

    def tearDown(self):
        for p in self.patchers:
            p.stop()
        try:
            os.unlink(self.db_path)
        except:
            pass
        app.dependency_overrides = {}

    def set_user_context(self, uid, role):
        """Helper to override auth dependencies"""
        user_payload = {"u": uid, "r": role, "sub": "test", "u_name": "admin" if role=="admin" else "user"}
        override = lambda token=None: user_payload
        app.dependency_overrides[get_current_user] = override
        app.dependency_overrides[login_required] = override
        app.dependency_overrides[admin_required] = override

    def test_scope_validation_logic(self):
        """Unit Test for validate_scan_target logic"""
        # Scenario 1: Empty Scope (Fail Closed)
        user = {"scan_scope": "{}"}
        self.assertFalse(validate_scan_target(user, "example.com"))
        
        # Scenario 2: Allow Domain Match
        user = {"scan_scope": json.dumps({"allow_domains": ["example.com"]})}
        self.assertTrue(validate_scan_target(user, "example.com"))
        self.assertTrue(validate_scan_target(user, "https://example.com"))
        self.assertFalse(validate_scan_target(user, "google.com"))
        
        # Scenario 3: Allow Wildcard
        user = {"scan_scope": json.dumps({"allow_domains": ["*.corp.com"]})}
        self.assertTrue(validate_scan_target(user, "api.corp.com"))
        self.assertFalse(validate_scan_target(user, "corp.com.evil.com")) # Should fail if logic is correct
        
        # Scenario 4: Deny Precedence
        user = {"scan_scope": json.dumps({
            "allow_domains": ["*.corp.com"],
            "deny_domains": ["secret.corp.com"]
        })}
        self.assertTrue(validate_scan_target(user, "public.corp.com"))
        self.assertFalse(validate_scan_target(user, "secret.corp.com"))

    def test_profile_update_restrictions(self):
        """Verify only full_name can be updated, not username"""
        # Login as User
        self.set_user_context(self.user_id, "member")
        
        payload = {"full_name": "Updated Name", "username": "hacker"}
        
        res = self.client.post("/user/me/profile", json=payload)
        self.assertEqual(res.status_code, 200)
        
        # Verify DB
        user = self.db.get_user_by_username("user")
        self.assertEqual(user["full_name"], "Updated Name")
        self.assertEqual(user["username"], "user") # MUST NOT CHANGE

    def test_theme_update(self):
        """Verify theme persistence"""
        self.set_user_context(self.user_id, "member")
        
        res = self.client.post("/user/me/theme", json={"theme": "light"})
        self.assertEqual(res.status_code, 200)
        
        user = self.db.get_user_by_username("user")
        self.assertEqual(user["theme"], "light")

    def test_admin_create_user_strict_schema(self):
        """Verify Admin can create user with strict permissions"""
        # Login as Admin
        self.set_user_context(self.admin_id, "admin")
        
        payload = {
            "username": "newadmin",
            "password": "Password123!",
            "role": "admin",
            "full_name": "New Admin",
            "permissions": ["ADMIN_USERS", "VIEW_LOGS"],
            "scan_scope": {"allow_domains": ["internal.local"], "allow_ip_ranges": [], "deny_domains": [], "deny_ip_ranges": []},
            "is_active": True
        }
        
        res = self.client.post("/admin/users", json=payload)
        if res.status_code != 200:
             print("Admin Create Error:", res.json())
        self.assertEqual(res.status_code, 200)
        
        # Verify DB content
        new_user = self.db.get_user_by_username("newadmin")
        self.assertIsNotNone(new_user)
        self.assertEqual(json.loads(new_user["permissions"]), ["ADMIN_USERS", "VIEW_LOGS"])
        
        scope = json.loads(new_user["scan_scope"])
        self.assertEqual(scope["allow_domains"], ["internal.local"])

    def test_audit_log_diffs(self):
        """Verify Audit Logs capture DIFFs"""
        # Login as Admin
        self.set_user_context(self.admin_id, "admin")
        
        # Update self (admin) role permissions
        payload = {
            "permissions": ["SCAN_RUN"]
        }
        
        # Current perms empty
        res = self.client.patch(f"/admin/users/{self.admin_id}", json=payload)
        self.assertEqual(res.status_code, 200)
        
        # Check Logs with retries or direct DB check
        with self.db._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM audit_logs WHERE action='USER_UPDATED'").fetchall()
            
        self.assertTrue(len(rows) > 0)
        latest = rows[-1]
        details = json.loads(latest["details"])
        
        self.assertIn("diff", details)
        self.assertIn("permissions", details["diff"])
        # Old permissions likely [], New ["SCAN_RUN"]
        self.assertEqual(details["diff"]["permissions"]["new"], ["SCAN_RUN"])

if __name__ == '__main__':
    unittest.main()
