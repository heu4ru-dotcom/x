
import os
import base64
import json
import time
import hmac
import hashlib

SESSION_SECRET = os.environ.get("CG_SESSION_SECRET", "UNSAFE_DEFAULT_CHANGE_ME_IMMEDIATELY")

def _sign(data: str) -> str:
    return hmac.new(SESSION_SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()

def create_session_token(user_id: int, role: str) -> str:
    payload = {
        "u": user_id,
        "r": role,
        "s": "manual_trigger_session",
        "exp": int(time.time()) + (8 * 3600)
    }
    payload_str = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    signature = _sign(payload_str)
    return f"{payload_str}.{signature}"

if __name__ == "__main__":
    token = create_session_token(1, "super_admin")
    print(token)
