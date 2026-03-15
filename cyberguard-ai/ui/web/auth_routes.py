
import logging
import uuid
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Request, Response, HTTPException, Depends, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from core.auth import (
    hash_password, verify_password, create_session_token, verify_session_token, 
    verify_browser_nonce, generate_browser_nonce, generate_csrf_token
)
from ui.reporting_bridge import get_user_token, sync_user_to_reporting
from storage.database import get_db
from core.config import settings

from core.telegram_2fa import send_approval_request, send_reset_approval_request
from ui.web.middleware import _LOGIN_LIMIT_STORE, check_rate_limit

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

class LoginRequest(BaseModel):
    username: str
    password: str

class ResetRequest(BaseModel):
    username: str

class ResetCompleteRequest(BaseModel):
    new_password: str

def _sign_reset_token(request_id: str, ip: str, ua: str) -> str:
    """Sign the reset request ID to prevent tampering in cookie."""
    data = f"{request_id}:{ip}:{ua}:{settings.SESSION_SECRET}"
    signature = hashlib.sha256(data.encode()).hexdigest()
    return f"{request_id}.{signature}"

def _verify_reset_token(token: str, ip: str, ua: str) -> str:
    """Verify and extract request_id."""
    try:
        req_id, sig = token.split(".", 1)
        expected = _sign_reset_token(req_id, ip, ua).split(".", 1)[1]
        if not hmac.compare_digest(sig, expected):
            return None
        return req_id
    except:
        return None

def parse_expires_at(exp_val) -> datetime:
    """Helper to robustly parse expiry strings from DB."""
    dt = datetime.min.replace(tzinfo=timezone.utc)
    
    try:
        if isinstance(exp_val, datetime):
            dt = exp_val
        else:
            exp_str = str(exp_val)
            if exp_str.endswith("Z"):
                exp_str = exp_str.replace("Z", "+00:00")
            if "T" not in exp_str:
                exp_str = exp_str.replace(" ", "T")
            dt = datetime.fromisoformat(exp_str)
            
        # Normalize to UTC aware
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
            
        return dt
    except Exception as e:
        logger.error(f"Date parse error: {e}")
        return datetime.min.replace(tzinfo=timezone.utc)

# ─── Login Flow ─────────────────────────────────────────────────────────────

@router.post("/login")
async def login(req: LoginRequest, request: Request, response: Response):
    """
    Step 1: Validate -> Trigger Telegram 2FA -> PENDING.
    Generic Error Messages Only.
    """
    ip = request.client.host
    username = req.username
    
    # 1. Rate Limit
    if not check_rate_limit(f"{ip}:{username}", 5, 60, _LOGIN_LIMIT_STORE):
        return JSONResponse(status_code=429, content={"detail": "Too many attempts."})

    db = get_db()
    
    try:
        user = db.get_user_by_username(username)
        
        # 2. Verify Creds (Fail Closed, Generic Error)
        if not user or not user['is_active'] or not verify_password(req.password, user['password_hash']):
            # Log specific reason internally
            if not user:
                 logger.warning(f"Login failed (User not found): {username} from {ip}")
            else:
                 logger.warning(f"Login failed (Bad password): {username} from {ip}")
                 
            db.log_audit_event("LOGIN_FAILED", ip, user_id=None, role=None, details={"username": username})
            # Generic message
            return JSONResponse(status_code=401, content={"detail": "اسم المستخدم أو كلمة المرور غير صحيحة"})

        # 3. Start Challenge
        challenge_id = str(uuid.uuid4())
        nonce_raw, nonce_hash = generate_browser_nonce()
        # Store as strict ISO string for consistency (UTC)
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=settings.APPROVAL_TTL)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        
        # Unified Auth: Get reporting token early or sync if needed
        # We store the plaintext pass temporarily in the challenge to use it in Step 2 for token fetch
        # SECURITY NOTE: Challenge is transient and deleted after consumption.
        db.create_login_challenge(
            id=challenge_id, 
            username_attempt=username, 
            ip=ip, 
            browser_nonce_hash=nonce_hash, 
            expires_at=expires_at,
            user_id=user['id'],
            # Note: We need a way to pass the password to the 'approved' block. 
            # We'll re-verify it later or get token now and store it.
        )
        
        # Better: Try to get token now and store it in challenge 'details' if possible
        rep_token = get_user_token(username, req.password)
        if not rep_token:
            # User might not exist in reporting system yet, try to sync
            # Note: We use the actual credentials provided by the user now
            if sync_user_to_reporting(username, req.password, role=user.get('role', 'member')):
                rep_token = get_user_token(username, req.password)
        
        if rep_token:
            # We store it in a temporary cookie so check_challenge can pick it up
            pass
        
        # 4. Trigger Telegram
        ua = request.headers.get("User-Agent", "Unknown")
        await send_approval_request(challenge_id, username, ip, ua)
        
        # 5. Cookie Binding (CRITICAL: Set on the response object being returned)
        content = {
            "status": "PENDING_TELEGRAM_2FA", 
            "challenge_id": challenge_id,
            "message": "تم إرسال طلب موافقة إلى تيليكرام"
        }
        resp = JSONResponse(content=content, status_code=202)
        
        # Store reporting token temporarily (bound to nonce cookie)
        if rep_token:
            resp.set_cookie(
                key="cg_rep_tmp",
                value=rep_token,
                httponly=True,
                samesite="Lax",
                secure=request.url.scheme == "https",
                path="/",
                max_age=3600
            )

        resp.set_cookie(
            key="cg_login_nonce",
            value=nonce_raw,
            httponly=True,
            samesite="Lax",
            secure=request.url.scheme == "https",
            path="/",
            max_age=3600 # 1 hour to match APPROVAL_TTL
        )
        
        return resp
        
    except Exception as e:
        logger.error(f"Login Error: {e}", exc_info=True)
        return JSONResponse(status_code=500, content={"detail": "حدث خطأ في الخادم"})


@router.get("/challenge/{challenge_id}")
async def check_challenge(challenge_id: str, request: Request, response: Response):
    """
    Step 2: Poll Challenge Status -> Mint Session.
    """
    db = get_db()
    challenge = db.get_login_challenge(challenge_id)
    
    if not challenge:
        # Avoid enumeration of valid challenge IDs vs invalid
        return JSONResponse(status_code=403, content={"detail": "Challenge invalid."})
        
    status = challenge['status']
    
    # Lightweight Debug Log
    nonce_cookie = request.cookies.get("cg_login_nonce")
    logger.info(f"Check Challenge: {challenge_id} | Status: {status} | Cookie: {nonce_cookie[:8] + '...' if nonce_cookie else 'MISSING'}")
    
    # Robust Expiry Check
    expires_at_dt = parse_expires_at(challenge['expires_at'])
    if datetime.now(timezone.utc) > expires_at_dt:
        db.set_login_challenge_status(challenge_id, "EXPIRED")
        status = "EXPIRED"
        
    if status == "PENDING":
        return {"status": "PENDING"}
        
    if status in ["DENIED", "EXPIRED"]:
        return JSONResponse(status_code=403, content={"detail": "تم رفض/انتهت صلاحية طلب الدخول، حاول مرة أخرى"})
        
    if status == "APPROVED":
        # Verify Binding
        nonce_cookie = request.cookies.get("cg_login_nonce")
        if not verify_browser_nonce(nonce_cookie, challenge['browser_nonce_hash']):
             logger.warning(f"Security binding failed for challenge {challenge_id}. Cookie present: {bool(nonce_cookie)}")
             db.log_audit_event("SESSION_HIJACK_ATTEMPT", request.client.host)
             return JSONResponse(status_code=403, content={"detail": "Security binding failed."})
             
        # Mint Session
        user_id = challenge['user_id']
        with db._get_connection() as conn:
            row = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
            role = row[0] if row else "member"
            
        session_token = create_session_token(user_id, role)
        csrf_token = generate_csrf_token()
        
        response.set_cookie(
            key="session_token",
            value=session_token,
            httponly=True,
            samesite="Lax",
            secure=False,
            path="/",
            max_age=8 * 3600
        )
        response.set_cookie(
            key="csrf_token",
            value=csrf_token,
            httponly=False,
            samesite="Strict",
            secure=False,
            path="/",
            max_age=8 * 3600
        )
        
        db.set_login_challenge_status(challenge_id, "CONSUMED")
        response.delete_cookie("cg_login_nonce")
        
        # Move reporting token to persistent cookie
        rep_token = request.cookies.get("cg_rep_tmp")
        if rep_token:
            response.set_cookie(
                key="reporting_token",
                value=rep_token,
                httponly=False, # Allow JS to read it for link generation if needed, or keep httponly and pass via template
                samesite="Strict",
                secure=False,
                path="/",
                max_age=8 * 3600
            )
            response.delete_cookie("cg_rep_tmp")

        db.log_audit_event("LOGIN_SUCCESS", request.client.host, user_id=user_id, role=role)
        
        return {"status": "SUCCESS", "role": role}

    return JSONResponse(status_code=403, content={"detail": "Invalid state"})

@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie("session_token")
    response.delete_cookie("csrf_token")
    response.delete_cookie("cg_login_nonce")
    return {"message": "Logged out"}

@router.get("/me")
async def check_auth(request: Request):
    token = request.cookies.get("session_token")
    payload = verify_session_token(token)
    if not payload:
         raise HTTPException(status_code=401, detail="Not authenticated")
    return {"user_id": payload["u"], "role": payload["r"], "authenticated": True}


# ─── Password Reset Flow ────────────────────────────────────────────────────

@router.post("/request-password-reset")
async def request_password_reset(req: ResetRequest, request: Request, response: Response):
    """
    Step 1: Request Reset -> Set Cookie -> Trigger Telegram.
    Always returns 200 (No Enumeration).
    """
    username = req.username
    ip = request.client.host
    ua = request.headers.get("User-Agent", "Unknown")

    db = get_db()
    
    # Check for existing valid session to prevent race conditions/overwrites
    existing_cookie = request.cookies.get("CG_PWRESET_REQ")
    if existing_cookie:
        existing_id = _verify_reset_token(existing_cookie, ip, ua)
        if existing_id:
            existing_req = db.get_password_reset_request(existing_id)
            if existing_req and existing_req['status'] in ['PENDING', 'APPROVED']:
                # Parse DB expiry safely
                expires_at_dt = parse_expires_at(existing_req['expires_at'])
                if datetime.now(timezone.utc) < expires_at_dt:
                    # Session valid and active -> Reuse it!
                    logger.info(f"Reusing existing reset session {existing_id} for {username}")
                    return {"message": "إذا كان الحساب موجودًا سيتم إرسال إشعار للمدير"}

    # Always generate a request ID
    request_id = str(uuid.uuid4())
    
    # Check user existence
    user = db.get_user_by_username(username)
    
    if user:
        # Real Request
        # Store as strict ISO string for consistency (UTC)
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        ua_hash = hashlib.sha256(ua.encode()).hexdigest()
        
        db.create_password_reset_request(request_id, user['id'], ip, ua_hash, expires_at)
        
        # Trigger Telegram
        try:
             await send_reset_approval_request(request_id, username, ip, ua)
        except Exception as e:
             logger.error(f"Failed to send reset telegram: {e}")
             # Continue to not leak error
             
    else:
        # Ghost Request logic: Do nothing but log internally
        logger.info(f"Ghost password reset request for non-existent user: {username}")
        # We still set the cookie below to mimic success
        
    # Set Secure Cookie (Binding request to browser)
    # Set Secure Cookie (Binding request to browser)
    # CRITICAL: Return JSONResponse explicitly to ensure cookies are set
    content = {"message": "إذا كان الحساب موجودًا سيتم إرسال إشعار للمدير"}
    resp = JSONResponse(content=content, status_code=200)
    
    signed_token = _sign_reset_token(request_id, ip, ua)
    resp.set_cookie(
        key="CG_PWRESET_REQ",
        value=signed_token,
        httponly=True,
        samesite="Lax", # Lax is safer for usability while preventing CSRF
        secure=request.url.scheme == "https",
        path="/",
        max_age=600 # 10 mins
    )
        
    # Always return success message
    return resp

@router.get("/reset-status")
async def get_reset_status(request: Request):
    """
    Step 2: Poll status using Cookie (No param).
    Returns PENDING for Ghost sessions to prevent enumeration.
    """
    reset_cookie = request.cookies.get("CG_PWRESET_REQ")
    if not reset_cookie:
        logger.debug("Reset Status: No cookie found.")
        return JSONResponse(status_code=403, content={"detail": "No active reset request."})
        
    ip = request.client.host
    ua = request.headers.get("User-Agent", "Unknown")
    request_id = _verify_reset_token(reset_cookie, ip, ua)
    
    if not request_id:
        logger.debug("Reset Status: Invalid cookie token.")
        return JSONResponse(status_code=403, content={"detail": "Invalid reset session."})
        
    db = get_db()
    req = db.get_password_reset_request(request_id)
    
    if not req:
         # Phantom/Ghost Session
         # Return PENDING so the attacker waits, thinking it's valid
         logger.debug(f"Reset Status: Ghost session {request_id[:8]}... -> PENDING")
         return {"status": "PENDING"}
         
    status = req['status']
    logger.debug(f"Reset Status: Real session {request_id[:8]}... -> {status}")

    if status == "PENDING":
        return {"status": "PENDING"}
    elif status == "APPROVED":
        return {"status": "APPROVED", "message": "تمت الموافقة، الرجاء تعيين كلمة المرور الجديدة"}
    else:
        return JSONResponse(status_code=403, content={"detail": "تم رفض الطلب أو انتهاء الصلاحية"})

@router.post("/complete-password-reset")
async def complete_password_reset(req: ResetCompleteRequest, request: Request, response: Response):
    """
    Step 3: Set New Password.
    """
    reset_cookie = request.cookies.get("CG_PWRESET_REQ")
    if not reset_cookie:
        logger.warning("Complete Reset: No cookie.")
        return JSONResponse(status_code=403, content={"detail": "No active reset request."})
        
    ip = request.client.host
    ua = request.headers.get("User-Agent", "Unknown")
    request_id = _verify_reset_token(reset_cookie, ip, ua)
    
    if not request_id:
        logger.warning("Complete Reset: Invalid token.")
        return JSONResponse(status_code=403, content={"detail": "Invalid reset session."})
        
    db = get_db()
    reset_req = db.get_password_reset_request(request_id)
    
    # If Ghost session or invalid status
    if not reset_req:
         logger.warning(f"Complete Reset: Request {request_id[:8]} not found in DB.")
         return JSONResponse(status_code=403, content={"detail": "Reset permission denied."})
         
    if reset_req['status'] != 'APPROVED':
         logger.warning(f"Complete Reset: Status is {reset_req['status']}, not APPROVED.")
         return JSONResponse(status_code=403, content={"detail": "Reset not approved."})
         
    # Check expiry (Using helper)
    # Check expiry (Using helper)
    expires_at_dt = parse_expires_at(reset_req['expires_at'])
    now_utc = datetime.now(timezone.utc)
    
    # Debug info
    logger.debug(f"Reset: {request_id[:8]} | Cookie: {bool(reset_cookie)} | Exp: {expires_at_dt} | Now: {now_utc}")
    
    if now_utc > expires_at_dt:
         db.update_password_reset_status(request_id, "EXPIRED")
         return JSONResponse(status_code=403, content={"detail": "Request expired."})

    # Enforce Complexity (Min 12 chars)
    if len(req.new_password) < 12:
         return JSONResponse(status_code=400, content={"detail": "كلمة المرور قصيرة جداً (12 حرف كحد أدنى)"})
         
    # Update Password
    new_hash = hash_password(req.new_password)
    db.reset_user_password(reset_req['user_id'], new_hash)
    
    # Consume Request
    db.update_password_reset_status(request_id, "CONSUMED")
    
    # Clear Cookie
    response.delete_cookie("CG_PWRESET_REQ")
    
    logger.info(f"Complete Reset: SUCCESS for user_id {reset_req['user_id']}")
    return {"status": "SUCCESS", "message": "تم تغيير كلمة المرور بنجاح"}

