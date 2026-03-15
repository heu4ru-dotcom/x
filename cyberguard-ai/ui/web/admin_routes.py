"""
Admin Routes for CyberGuard-AI.
User Management, Security Config, and Audit Logs.
"""

import json
from fastapi import APIRouter, Request, HTTPException, Depends
from pydantic import BaseModel
from typing import Dict, Optional, List, Any
from storage.database import get_db
from core.auth import hash_password, verify_session_token, has_permission
from ui.reporting_bridge import sync_user_to_reporting

router = APIRouter(prefix="/admin", tags=["admin"])

async def admin_required(request: Request):
    """Dependency to ensure user is an admin."""
    token = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if payload.get("r") not in ["admin", "super_admin"]:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return payload


# ─── Models ───

class CreateUserRequest(BaseModel):
    username: str
    password: str
    full_name: str = ""
    role: str = "member"
    permissions: List[str] = []
    features: Dict[str, bool] = {} 

class UpdateUserRequest(BaseModel):
    full_name: Optional[str] = None
    role: Optional[str] = None
    permissions: Optional[List[str]] = None
    features: Optional[Dict[str, bool]] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None


@router.post("/users")
async def create_new_user(user_data: CreateUserRequest, req: Request, admin=Depends(admin_required)):
    # Should enforce MANAGE_USERS permission
    # admin_user = await permission_required("MANAGE_USERS")(req, admin)
    
    db = get_db()
    pwd_hash = hash_password(user_data.password)
    
    # Prepare JSONs
    perms_json = json.dumps(user_data.permissions)
    
    with db._get_connection() as conn:
        try:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO users (username, password_hash, full_name, role, permissions, features, is_active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
            """, (
                user_data.username, 
                pwd_hash, 
                user_data.full_name, 
                user_data.role, 
                perms_json, 
                json.dumps(user_data.features)
            ))
            uid = cursor.lastrowid
            conn.commit()
            
            # Unified Auth: Background Sync
            try:
                sync_user_to_reporting(
                    user_data.username, 
                    user_data.password, 
                    user_data.full_name, 
                    user_data.role
                )
            except Exception as se:
                logger.error(f"Post-create sync failed: {se}")
        except Exception as e:
             raise HTTPException(status_code=400, detail=f"Username exists or invalid data: {str(e)}")
    
    # Audit Log
    db.log_audit_event("USER_CREATED", req.client.host, user_id=admin["u"], role="admin", 
                       details={"new_user": user_data.username, "role": user_data.role})
    return {"id": uid, "username": user_data.username}

@router.get("/users")
async def list_all_users(req: Request, admin=Depends(admin_required)):
    db = get_db()
    return db.list_users()

@router.patch("/users/{user_id}")
async def update_existing_user(user_id: int, update: UpdateUserRequest, req: Request, admin=Depends(admin_required)):
    # Should enforce MANAGE_USERS
    db = get_db()
    
    # 1. Fetch current state for Diff
    old_user = None
    with db._get_connection() as conn:
         conn.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))
         old_user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
         
    if not old_user:
        raise HTTPException(status_code=404, detail="User not found")

    updates = {}
    diffs = {}
    
    if update.full_name is not None: 
        updates["full_name"] = update.full_name
        if old_user["full_name"] != update.full_name: diffs["full_name"] = {"old": old_user["full_name"], "new": update.full_name}
        
    if update.role: 
        updates["role"] = update.role
        if old_user["role"] != update.role: diffs["role"] = {"old": old_user["role"], "new": update.role}
        
    if update.permissions is not None: 
        updates["permissions"] = json.dumps(update.permissions)
        # Load old perms safely
        try: old_p = json.loads(old_user["permissions"])
        except: old_p = []
        if sorted(old_p) != sorted(update.permissions):
             diffs["permissions"] = {"old": old_p, "new": update.permissions}


    if update.features is not None: 
        updates["features"] = json.dumps(update.features)
        
    if update.is_active is not None: 
        updates["is_active"] = update.is_active
        if bool(old_user["is_active"]) != update.is_active: diffs["is_active"] = {"old": bool(old_user["is_active"]), "new": update.is_active}

    if update.password: 
        updates["password_hash"] = hash_password(update.password)
        diffs["password"] = "CHANGED"
    
    if updates:
        db.update_user(user_id, **updates)
        
        # Unified Auth: Sync if password or role changed
        if update.password or update.role or update.full_name:
            # We need the current username and potentially password (if not changed)
            sync_user_to_reporting(
                old_user["username"], 
                update.password or "SAME", # The sync-user endpoint should handle "SAME" if password is not being updated
                update.full_name or old_user["full_name"],
                update.role or old_user["role"]
            )

        # Log only if there are diffs
        if diffs:
            db.log_audit_event("USER_UPDATED", req.client.host, user_id=admin["u"], role="admin", 
                               details={"target_id": user_id, "diff": diffs})
            
    return {"status": "updated"}

@router.delete("/users/{user_id}")
async def delete_user(user_id: int, req: Request, admin=Depends(admin_required)):
    # Fail-Closed: Prevent deleting self
    if int(admin["u"]) == int(user_id):
        raise HTTPException(status_code=400, detail="Cannot delete your own account.")
        
    db = get_db()
    
    # Fail-Closed: Prevent deleting last Super Admin
    with db._get_connection() as conn:
        target_role = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
        if target_role and target_role[0] == 'super_admin':
            count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND is_active = 1").fetchone()[0]
            if count <= 1:
                raise HTTPException(status_code=400, detail="Cannot delete the last Super Admin.")
                
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        
    db.log_audit_event("USER_DELETED", req.client.host, user_id=admin["u"], role="admin", details={"target_id": user_id})
    return {"status": "deleted"}

@router.get("/audit")
async def get_audit_logs(req: Request, admin=Depends(admin_required)):
    # Requires VIEW_AUDIT
    db = get_db()
    with db._get_connection() as conn:
        conn.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))
        # Limit to last 100 for now
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100").fetchall()
    return rows

@router.get("/approvers")
async def list_approvers(req: Request, admin=Depends(admin_required)):
    db = get_db()
    return db.list_telegram_approvers()
