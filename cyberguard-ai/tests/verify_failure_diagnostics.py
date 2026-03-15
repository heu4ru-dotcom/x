
import asyncio
import os
import sys
from unittest.mock import MagicMock, patch

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ui.web.app import active_scans, get_scan_status

async def test_failure_diagnostics_api():
    session_id = 888
    # 1. Test failure in active_scans (memory)
    active_scans[session_id] = {
        "status": "error",
        "logs": ["Starting...", "FAILED!"],
        "failure_reason": "Simulated exception",
        "error": "Backend Error",
        "termination_reason": "TIMEOUT"
    }
    
    mock_db = MagicMock()
    mock_db.get_session_results.return_value = {
        "session": {
            "id": session_id,
            "status": "error",
            "failure_reason": "DB Failure Reason",
            "error": "DB Error",
            "user_id": 1
        }
    }
    mock_user = {"u": 1, "r": "user"}
    
    with patch("ui.web.app.get_db", return_value=mock_db):
        # Fetch status
        resp = await get_scan_status(session_id, user=mock_user)
        
        print(f"Memory Diagnostics:")
        print(f"  failure_reason: {resp.get('failure_reason')}")
        print(f"  error: {resp.get('error')}")
        print(f"  termination_reason: {resp.get('termination_reason')}")
        
        assert resp["failure_reason"] == "Simulated exception"
        assert resp["error"] == "Backend Error"
        assert resp["termination_reason"] == "TIMEOUT"
        
        # 2. Test fallback to DB when NOT in memory
        del active_scans[session_id]
        resp_db = await get_scan_status(session_id, user=mock_user)
        
        print(f"\nDB Diagnostics (Fallback):")
        print(f"  failure_reason: {resp_db.get('failure_reason')}")
        print(f"  error: {resp_db.get('error')}")
        
        assert resp_db["failure_reason"] == "DB Failure Reason"
        assert resp_db["error"] == "DB Error"

    print("\nAPI Diagnostic Verification PASSED")

if __name__ == "__main__":
    asyncio.run(test_failure_diagnostics_api())
