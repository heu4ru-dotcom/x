
import asyncio
import json
import os
import sys

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Mock active_scans and get_db
from ui.web.app import active_scans, get_scan_logs
from unittest.mock import MagicMock, patch

async def test_log_offsets():
    session_id = 999
    active_scans[session_id] = {
        "status": "running",
        "logs": ["line 1", "line 2", "line 3", "line 4", "line 5"]
    }
    
    # Mock DB and user
    mock_db = MagicMock()
    mock_db.get_session_results.return_value = {"session": {"user_id": 1, "status": "running"}}
    mock_user = {"u": 1, "r": "user"}
    
    with patch("ui.web.app.get_db", return_value=mock_db):
        # 1. Fetch from offset 0
        resp = await get_scan_logs(session_id, offset=0, user=mock_user)
        print(f"Offset 0: {len(resp['logs'])} logs, next_offset: {resp['next_offset']}")
        assert len(resp['logs']) == 5
        assert resp['next_offset'] == 5
        
        # 2. Fetch from offset 3
        resp = await get_scan_logs(session_id, offset=3, user=mock_user)
        print(f"Offset 3: {len(resp['logs'])} logs, next_offset: {resp['next_offset']}")
        assert len(resp['logs']) == 2
        assert resp['logs'] == ["line 4", "line 5"]
        assert resp['next_offset'] == 5
        
        # 3. Fetch from offset 5 (no new logs)
        resp = await get_scan_logs(session_id, offset=5, user=mock_user)
        print(f"Offset 5: {len(resp['logs'])} logs, next_offset: {resp['next_offset']}")
        assert len(resp['logs']) == 0
        assert resp['next_offset'] == 5
        
        # 4. Fetch with invalid high offset (reset logic)
        resp = await get_scan_logs(session_id, offset=10, user=mock_user)
        print(f"Offset 10: {len(resp['logs'])} logs, next_offset: {resp['next_offset']}, reset_required: {resp['reset_required']}")
        assert resp['reset_required'] == True
        assert len(resp['logs']) == 5
        assert resp['next_offset'] == 5

    print("Log offset verification PASSED")

if __name__ == "__main__":
    asyncio.run(test_log_offsets())
