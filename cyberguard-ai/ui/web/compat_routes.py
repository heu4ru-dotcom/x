"""
Compatibility Routes for CyberGuard-AI.
Provides stable endpoints for dashboard bootstrapping, ensuring guest access handles 
without blocking the UI.
"""

import logging
from fastapi import APIRouter, Request, Depends
from core.auth import verify_session_token
from storage.database import get_db

logger = logging.getLogger(__name__)

router = APIRouter(tags=["compatibility"])

@router.get("/user/me")
@router.get("/me")
async def get_current_user_compat(request: Request):
    """
    Returns user info if authenticated, otherwise returns a stable guest response.
    Overrides potential 401/404 gates to prevent dashboard boot-hang.
    """
    token = request.cookies.get("session_token")
    payload = verify_session_token(token)
    
    if not payload:
        return {
            "authenticated": False,
            "username": "guest",
            "full_name": "Guest User",
            "role": "guest",
            "features": {},
            "permissions": []
        }
    
    # If authenticated, try to get full details from DB
    try:
        db = get_db()
        user_id = payload.get("u")
        # Find user by ID or username
        with db._get_connection() as conn:
            import sqlite3
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT id, username, full_name, role, features, permissions FROM users WHERE id = ?", 
                (user_id,)
            ).fetchone()
            
            if row:
                user = dict(row)
                import json
                return {
                    "authenticated": True,
                    "id": user["id"],
                    "username": user["username"],
                    "full_name": user["full_name"],
                    "role": user["role"],
                    "features": json.loads(user["features"]) if isinstance(user["features"], str) else (user["features"] or {}),
                    "permissions": json.loads(user["permissions"]) if isinstance(user["permissions"], str) else (user["permissions"] or [])
                }
    except Exception as e:
        logger.error(f"Error fetching user details in compat route: {e}")

    # Fallback to payload data if DB fails but token is valid
    return {
        "authenticated": True,
        "username": payload.get("u_name", "user"),
        "role": payload.get("r", "member"),
        "features": {},
        "permissions": []
    }
