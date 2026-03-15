import unittest
from unittest.mock import patch, MagicMock, mock_open
import sys
import os
import json
from fastapi.testclient import TestClient

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ui.web.app import app, get_current_user

class TestDualModeAPI(unittest.TestCase):
    def setUp(self):
        # Override auth dependency
        app.dependency_overrides[get_current_user] = lambda: {"u": "admin", "r": "admin"}
        self.client = TestClient(app)
        # Provide CSRF token to pass the middleare
        self.csrf_token = "test_csrf_token"
        self.client.cookies.set("csrf_token", self.csrf_token)
        self.client.headers.update({"X-CSRF-Token": self.csrf_token})

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_health_check_basic(self):
        """Test the basic health check endpoint."""
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "operational")
        self.assertIn("version", data)

    @patch('core.health_check.health_check.run_all_checks')
    def test_health_check_status_structure(self, mock_run):
        """Test the comprehensive health status endpoint."""
        mock_run.return_value = {
            "status": "healthy",
            "components": {
                "database": {"status": "online"},
                "ollama": {"status": "online"}
            },
            "overall_status": "healthy"
        }
        
        response = self.client.get("/api/health/status")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertIn("components", data)
        self.assertIn("database", data["components"])
        self.assertEqual(data["components"]["database"]["status"], "online")

    @patch('ui.web.app.get_db')
    @patch('ui.web.app.BackgroundTasks.add_task')
    def test_start_scan_flow(self, mock_add_task, mock_get_db):
        """Test the scan start flow after RBAC and validation."""
        mock_db = MagicMock()
        mock_db.create_session.return_value = 123
        # Mock RBAC check
        mock_conn = MagicMock()
        mock_conn.execute.return_value.fetchone.return_value = (json.dumps({"can_scan": True}), "admin")
        mock_db._get_connection.return_value.__enter__.return_value = mock_conn
        mock_get_db.return_value = mock_db
        
        payload = {"target": "scanme.nmap.org", "model": "qwen2.5:7b"}
        response = self.client.post("/api/scan", json=payload)
        
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["session_id"], 123)
        self.assertEqual(response.json()["state"], "queued")

    @patch('ui.web.app.get_db')
    @patch('ui.web.app.active_scans', {}) # Clear active scans
    @patch('ui.web.app.os.path.exists')
    @patch('ui.web.app.open', new_callable=mock_open)
    def test_get_scan_status_integrity(self, mock_file, mock_exists, mock_get_db):
        """Test scan status with integrity check and metadata."""
        # Setup Mock DB Session
        mock_db = MagicMock()
        mock_db.get_session_results.return_value = {
            "session": {
                "id": 123,
                "target": "example.com",
                "status": "validated_pass",
                "pack_id": "pack_123",
                "pack_path": "/tmp/pack_123",
                "validator_all_pass": True
            }
        }
        mock_get_db.return_value = mock_db
        
        # Mock File Existence
        mock_exists.return_value = True
        
        # Mock Content
        contract_data = {
            "contract_version": "cg.contract.scan.v1",
            "contract_sha256": "abcdef123456",
            "status": "success"
        }
        mock_file.return_value.read.return_value = json.dumps(contract_data)
        
        # Patch verify_contract since it's imported in get_scan_status
        with patch('ui.web.app.verify_contract', return_value=True):
            response = self.client.get("/api/scan/123")
            self.assertEqual(response.status_code, 200)
            data = response.json()
            
            self.assertIn("integrity", data)
            self.assertTrue(data["integrity"]["valid"])
            self.assertEqual(data["integrity"]["contract_sha256"], "abcdef123456")

    @patch('ui.web.app.get_db')
    @patch('ui.web.app.os.path.isfile')
    def test_get_scan_status_report_booleans(self, mock_isfile, mock_get_db):
        """Verify report_exists and pdf_exists booleans match disk state."""
        mock_db = MagicMock()
        mock_db.get_session_results.return_value = {
            "session": {
                "id": 123,
                "status": "FINISHED",
                "pack_path": "/tmp/pack_123",
                "pack_id": "test_pack"
            }
        }
        mock_get_db.return_value = mock_db
        
        # Simulate report and PDF existing on disk
        mock_isfile.side_effect = lambda p: "report_final.md" in str(p) or ".pdf" in str(p)
        
        response = self.client.get("/api/scan/123")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertTrue(data.get("report_exists"))
        self.assertTrue(data.get("pdf_exists"))
        self.assertIn("report_url", data)
        self.assertIn("pdf_url", data)

if __name__ == '__main__':
    unittest.main()
