import pytest
import json
import time
from fastapi.testclient import TestClient
from ui.web.app import app
from core.app_settings import app_settings
from ui.pipeline_bridge import session_tracker

client = TestClient(app)

@pytest.fixture(autouse=True)
def reset_settings():
    """Reset settings before each test."""
    app_settings.set("single_scan_mode", False)
    # Clear sessions
    for sid in session_tracker.list_active_ids():
        session_tracker.remove_session(sid)
    yield

def test_single_scan_mode_blocking():
    """Verify that Scan B is blocked if Scan A is running and mode is ON."""
    from ui.web.concurrency_guard import concurrency_guard
    from fastapi import HTTPException
    
    # 1. Enable Single Scan Mode
    app_settings.set("single_scan_mode", True)
    
    # Simulate an active session in tracker
    sid = 12345
    session_tracker.set_session(sid, {"target": "active-target.com", "status": "running"})
    
    # 3. Attempt check_and_block
    with pytest.raises(HTTPException) as excinfo:
        concurrency_guard.check_and_block()
    
    assert excinfo.value.status_code == 409
    data = excinfo.value.detail
    assert data["error_code"] == "SCAN_CONCURRENCY_BLOCKED"
    assert data["active_target"] == "active-target.com"

def test_single_scan_mode_allowed_when_finished():
    """Verify that Scan B is allowed if Scan A is finished."""
    from ui.web.concurrency_guard import concurrency_guard
    app_settings.set("single_scan_mode", True)
    
    # Start Scan A and finish it
    sid = 12345
    session_tracker.set_session(sid, {"target": "target1.com", "status": "finished"})
    
    # Should NOT raise 409 (should return None or just not raise)
    concurrency_guard.check_and_block()

def test_serialization_off_allows_concurrent():
    """Verify that multiple scans are allowed if mode is OFF."""
    from ui.web.concurrency_guard import concurrency_guard
    app_settings.set("single_scan_mode", False)
    
    # Start Scan A
    sid = 12345
    session_tracker.set_session(sid, {"target": "target1.com", "status": "running"})
    
    # Should NOT raise 409
    concurrency_guard.check_and_block()

def test_settings_persistence():
    """Verify settings persist to disk."""
    app_settings.set("single_scan_mode", True)
    
    # Create a new instance to simulate restart
    from core.app_settings import AppSettings
    # Hack to bypass singleton for testing persistence
    new_settings = AppSettings()
    new_settings._load()
    assert new_settings.get("single_scan_mode") is True
    
    app_settings.set("single_scan_mode", False)
    new_settings._load()
    assert new_settings.get("single_scan_mode") is False

def test_status_aware_blocking():
    """Only block on starting/running/in_progress."""
    app_settings.set("single_scan_mode", True)
    
    # Test cases: (status, expected_to_block)
    cases = [
        ("starting", True),
        ("running", True),
        ("in_progress", True),
        ("finished", False),
        ("failed", False),
        ("cancelled", False),
        ("error", False)
    ]
    
    from ui.web.concurrency_guard import concurrency_guard
    
    for status, should_block in cases:
        # Clear tracker
        for sid in session_tracker.list_active_ids():
            session_tracker.remove_session(sid)
            
        sid = 999
        session_tracker.set_session(sid, {"target": "target.com", "status": status})
        
        info = concurrency_guard.get_active_scan_info()
        if should_block:
            assert len(info) > 0, f"Status {status} should have been considered active"
        else:
            assert len(info) == 0, f"Status {status} should NOT have been considered active"
