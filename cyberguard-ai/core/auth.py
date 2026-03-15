"""
Core Authentication Module for CyberGuard-AI.
Handles password hashing, session tokens, and CSRF protection.
"""

import os
import hashlib
import hmac
import base64
import json
import time
from typing import Dict, Optional, Tuple
import secrets

try:
    from passlib.context import CryptContext
    # Prefer Argon2id
    pwd_context = CryptContext(schemes=["argon2", "bcrypt"], deprecated="auto")
except ImportError:
    # Fallback if passlib/argon2 not installed, though reqs should have it
    # We will assume bcrypt from standard library or simple hash + salt if absolutely necessary, 
    # but for production quality we expect dependencies to be met.
    # For now, let's use a simpler dependency-free fallback or assume user installs libs.
    # Given the instructions, we'll implement a wrapper that expects libraries or fails.
    import bcrypt
    pwd_context = None

SESSION_SECRET = os.environ.get("CG_SESSION_SECRET", "UNSAFE_DEFAULT_CHANGE_ME_IMMEDIATELY")
if SESSION_SECRET.startswith("UNSAFE"):
    if os.environ.get("CG_ALLOW_UNSAFE_SECRET") != "1":
        # In a real app we might raise error, but here we log a critical warning
        print("CRITICAL: CG_SESSION_SECRET is missing. Security is compromised.")

def hash_password(password: str) -> str:
    """Hash password using Argon2id (via passlib) or Bcrypt."""
    if pwd_context:
        return pwd_context.hash(password)
    else:
        # Fallback to direct bcrypt
        salt = bcrypt.gensalt()
        return bcrypt.hashpw(password.encode(), salt).decode()

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against hash."""
    if pwd_context:
        return pwd_context.verify(plain_password, hashed_password)
    else:
        return bcrypt.checkpw(plain_password.encode(), hashed_password.encode())

def create_session_token(user_id: int, role: str, session_id: Optional[str] = None) -> str:
    """
    Create a signed session token.
    Format: base64(json({u: user_id, r: role, s: session_id, exp: timestamp})) . signature
    """
    if not session_id:
        session_id = secrets.token_hex(16)
        
    payload = {
        "u": user_id,
        "r": role,
        "s": session_id,
        "exp": int(time.time()) + (8 * 3600)  # 8 hours hard expire
    }
    
    payload_str = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    signature = _sign(payload_str)
    
    return f"{payload_str}.{signature}"

def verify_session_token(token: str) -> Optional[Dict]:
    """Verify and decode session token."""
    try:
        if not token or "." not in token:
            return None
        
        payload_str, signature = token.split(".", 1)
        
        if not _verify(payload_str, signature):
            return None
            
        payload = json.loads(base64.urlsafe_b64decode(payload_str).decode())
        
        if payload.get("exp", 0) < time.time():
            return None
            
        return payload
    except Exception:
        return None

def generate_csrf_token() -> str:
    """Generate a random CSRF token."""
    return secrets.token_urlsafe(32)

def verify_browser_nonce(nonce_value: str, stored_hash: str) -> bool:
    """Verify that the browser nonce matches the stored hash."""
    if not nonce_value or not stored_hash:
        return False
        
    # Hash the nonce provided by browser
    hashed = hashlib.sha256(nonce_value.encode()).hexdigest()
    
    # Compare with constant time
    return hmac.compare_digest(hashed, stored_hash)

def generate_browser_nonce() -> Tuple[str, str]:
    """Generate (raw_nonce, hashed_nonce)."""
    raw = secrets.token_urlsafe(32)
    hashed = hashlib.sha256(raw.encode()).hexdigest()
    return raw, hashed

def _sign(data: str) -> str:
    """HMAC-SHA256 signature."""
    return hmac.new(SESSION_SECRET.encode(), data.encode(), hashlib.sha256).hexdigest()

def _verify(data: str, signature: str) -> bool:
    """Verify HMAC-SHA256 signature."""
    computed = _sign(data)
    return hmac.compare_digest(computed, signature)

# ─── Authorization & Scopes ───

def has_permission(user: Dict, required_perm: str) -> bool:
    """
    Check if user has specific permission.
    Fail-Closed: Default to False.
    """
    if not user: return False
    
    # 1. Parse permissions
    perms = []
    raw_perms = user.get("permissions", "[]")
    if isinstance(raw_perms, list):
        perms = raw_perms
    elif isinstance(raw_perms, str):
        try:
            perms = json.loads(raw_perms)
        except:
            perms = []
            
    # 2. Check
    return required_perm in perms

def validate_scan_target(user: Dict, target: str) -> bool:
    """
    Validate if target is allowed for this user using strict Allow/Deny Logic.
    Scope Schema: { "allow_domains":[], "allow_ip_ranges":[], "deny_domains":[], "deny_ip_ranges":[] }
    """
    if not user: return False
    
    # Parse scope
    scope = {}
    raw_scope = user.get("scan_scope", "{}")
    if isinstance(raw_scope, dict):
        scope = raw_scope
    elif isinstance(raw_scope, str):
        try:
            scope = json.loads(raw_scope)
            if isinstance(scope, list): # Backward compat migration
                scope = {"allow_domains": scope}
        except:
            scope = {}
            
    # Fail Closed if no configuration
    if not scope:
        return False

    # 1. Normalize target
    t = target.lower()
    t = t.replace("http://", "").replace("https://", "")
    if "/" in t: t = t.split("/")[0]
    if ":" in t: t = t.split(":")[0]
    
    # 2. Check Deny List First (Explicit Deny wins)
    deny_list = scope.get("deny_domains", []) or []
    for rule in deny_list:
        rule = rule.lower().strip()
        if rule == "*": return False # Deny All
        if rule.startswith("*."):
            if t.endswith(rule[1:]): return False
        elif rule == t: return False

    # 3. Check Allow List
    allow_list = scope.get("allow_domains", []) or []
    # If Allow list is empty => Deny All (Fail Closed) unless specific "Unrestricted" flag is implemented
    # For now, strict: Must be in allow list.
    
    match_found = False
    for rule in allow_list:
        rule = rule.lower().strip()
        if rule == "*": 
            match_found = True
            break
        if rule.startswith("*."):
            if t.endswith(rule[1:]):
                match_found = True
                break
        elif rule == t:
            match_found = True
            break
            
    return match_found
    # TODO: IP Range checks can be added here using `ipaddress` module if `target` resolves to IP
